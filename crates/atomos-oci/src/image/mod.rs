// SPDX-License-Identifier: Apache-2.0

//! Writing a container image of atomos's own, and reading one back: the
//! writer's half of this crate (Q-401 as D-20261225-0911 amends it;
//! [decision 0371] point 8; roadmap M15.27).
//!
//! An image is an ordered list of layers and its configuration, as the OCI
//! Image Format Specification v1.1 lays them out: each layer a tar of the
//! entries it is given, in the order given, written by atomos's own tar
//! writer ([decision 0135]) with every time the epoch and no owner's name,
//! so that the same entries are the same bytes and so the same digest; its
//! configuration the architecture, the operating system, the entry point
//! and a numeric user that is never root (Pod Security's `restricted`
//! profile refuses a container it cannot tell runs as another); its
//! manifest the two named by their digests. atomos's own services are two
//! layers -- the release's one base, and the service's own -- and nothing
//! here holds an image to two: a base shared by several images is the same
//! [`Layer`], the same blob in each.
//!
//! Several images go into one image layout ([`Layout`]): `oci-layout`,
//! `index.json` naming each image's manifest by its reference name, and
//! every blob once under `blobs/sha256/`, written as one tar archive, the
//! form a container runtime imports ([decision 0371] point 1).
//!
//! A layer is kept as tar, not compressed (`application/vnd.oci.image.layer.v1.tar`):
//! its digest is then the digest of its contents -- its `diff_id` -- and
//! nothing of a compressor's version reaches it, so a build of the same
//! entries is the same image on every machine whatever its zlib. What
//! carries the layout -- the system's slot -- compresses it.
//!
//! What was written is read back by [`read`], every blob held to its digest
//! and every layer read through [`crate::layer`]: what a build serves from
//! its cache is checked so, and the fuzz targets read through it.
//!
//! ```
//! use std::num::NonZeroU32;
//!
//! use atomos_oci::image::{Configuration, Image, Layer, Layout};
//! use atomos_oci::layer::{Kind, Present};
//!
//! let program = Present {
//!     path: "usr/lib/atomos/atomos-identity".to_owned(),
//!     kind: Kind::File(b"\x7fELF".to_vec()),
//!     mode: 0o755,
//!     uid: 0,
//!     gid: 0,
//!     xattrs: Default::default(),
//! };
//! let base = Layer::of(&[])?;
//! let own = Layer::of(std::slice::from_ref(&program))?;
//! let configuration = Configuration {
//!     entry_point: vec![format!("/{}", program.path)],
//!     user: NonZeroU32::MIN,
//!     group: 1,
//! };
//! let image = Image { layers: vec![&base, &own], configuration };
//! let archive = Layout::new(vec![("identity".to_owned(), image)]).archive()?;
//! let read = atomos_oci::image::read(&archive.bytes)?;
//! assert_eq!(read[0].manifest, archive.images[0].manifest);
//! # Ok::<(), atomos_oci::image::Error>(())
//! ```
//!
//! [decision 0135]: ../../../../docs/decisions/0135-tar-and-zip-are-atomos-s-own.md
//! [decision 0371]: ../../../../docs/decisions/0371-the-image-store.md

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use atomos_archive::name::{Bounds, Form, Name};
use atomos_archive::tar::Kind as TarKind;
use atomos_archive::tar::{Format, Header, Writer};
use atomos_archive_read::limits::Limits;
use atomos_archive_read::tar;
use atomos_cryptography::digest::{Standard, standard};
use serde::{Deserialize, Serialize};

use crate::digest::Digest;
use crate::layer::{self, Allowance, Entry, Kind, Present};
use crate::manifest::{ARCHITECTURE, OS};

/// The media type of a layer this writes: a tar, uncompressed.
pub const LAYER: &str = "application/vnd.oci.image.layer.v1.tar";

/// The media type of an image's configuration.
pub const CONFIGURATION: &str = "application/vnd.oci.image.config.v1+json";

/// The media type of an image's manifest.
pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// The media type of an image layout's index.
pub const INDEX: &str = "application/vnd.oci.image.index.v1+json";

/// The annotation an index names an image by: its reference name (the
/// specification's "Pre-Defined Annotation Keys").
pub const REFERENCE_NAME: &str = "org.opencontainers.image.ref.name";

/// The version of the image layout this writes, as `oci-layout` says it.
pub const LAYOUT_VERSION: &str = "1.0.0";

/// The version of the schema a manifest and an index are written in: the
/// one the specification defines, 2.
pub const SCHEMA_VERSION: u32 = 2;

/// The file of a layout that says which layout it is.
const LAYOUT_FILE: &str = "oci-layout";

/// The file of a layout that names its images.
const INDEX_FILE: &str = "index.json";

/// The directory of a layout's blobs, by their algorithm.
const BLOBS: &str = "blobs/sha256";

/// The most a layout's index, a manifest or a configuration may be, read:
/// a document of a few hundred bytes for every image and layer.
const DOCUMENT: u64 = 4 << 20;

atomos_error::error! {
    /// Why an image could not be written or read.
    #[derive(Debug)]
    pub enum Error {
        /// A path that is no canonical name of a member: absolute, empty, with
        /// an empty, `.` or `..` component, a zero byte or a trailing slash.
        #[error("the layer would name {path:?}, which is no member's canonical name")]
        Path {
            /// The path as given, escaped.
            path: String,
        },

        /// A path given twice in one layer.
        #[error("the layer would name {path:?} twice; a layer names each path once")]
        Twice {
            /// The path.
            path: String,
        },

        /// A hard link to no file earlier in the layer.
        #[error(
            "the layer would link {path:?} to {target:?}, which is no file laid before it in the \
             layer; a hard link names a file of its own layer laid before it"
        )]
        Unlinked {
            /// The link.
            path: String,
            /// What it names.
            target: String,
        },

        /// An entry with extended attributes, which atomos's own layers carry
        /// none of: a file capability is one, and no file of atomos's raises a
        /// privilege ([decision 0325]).
        ///
        /// [decision 0325]: ../../../../docs/decisions/0325-no-file-of-an-image-raises-a-privilege.md
        #[error(
            "the layer would give {path:?} extended attributes; atomos's own layers carry none, \
             as no file of atomos's raises a privilege (decision 0325)"
        )]
        Attributes {
            /// Where.
            path: String,
        },

        /// A file set-user-ID or set-group-ID, which no file of atomos's is
        /// ([decision 0325]).
        ///
        /// [decision 0325]: ../../../../docs/decisions/0325-no-file-of-an-image-raises-a-privilege.md
        #[error(
            "the layer would make {path:?} set-user-ID or set-group-ID (mode {mode:o}); no file of \
             atomos's raises a privilege (decision 0325)"
        )]
        Privileged {
            /// Where.
            path: String,
            /// The mode given.
            mode: u32,
        },

        /// A member the tar writer cannot write.
        #[error("writing a layer")]
        Tar(#[source] atomos_archive::tar::Error),

        /// A document that could not be written as canonical JSON.
        #[error("writing an image's {what}")]
        Json {
            /// The document.
            what: &'static str,
            /// What the writer said.
            #[source]
            source: atomos_json::canonical::Error,
        },

        /// An image whose entry point is no program by its absolute path: one
        /// no runtime can start.
        #[error(
            "the image {name:?} would start {entry_point:?}, and an image starts a program by its \
             absolute path"
        )]
        Unstartable {
            /// The image's name.
            name: String,
            /// Its entry point.
            entry_point: Vec<String>,
        },

        /// Two images of one layout under one reference name.
        #[error("the layout would name two images {name:?}; an index names each image once")]
        Named {
            /// The name.
            name: String,
        },

        /// An archive that is no image layout atomos wrote, said by what is
        /// wrong with it.
        #[error("the image layout cannot be read: {why}")]
        Unread {
            /// What is wrong.
            why: String,
        },

        /// A layer of the layout that does not read.
        #[error("the image layout's layer {digest}")]
        Layer {
            /// The layer.
            digest: String,
            /// Why.
            #[source]
            source: layer::Error,
        },
    }
}

/// One layer: the tar of its entries, and its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    /// The tar.
    bytes: Vec<u8>,
    /// Its digest, which is also its `diff_id`: the tar is not compressed.
    digest: Digest,
}

impl Layer {
    /// The layer that lays `entries`, in their order: every path a member's
    /// canonical name, each once, a hard link to a file before it, no
    /// extended attribute and no file set-ID; each member dated the epoch,
    /// with no owner's or group's name -- the same entries, the same bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Path`], [`Error::Twice`], [`Error::Unlinked`],
    /// [`Error::Attributes`] and [`Error::Privileged`], naming the entry;
    /// [`Error::Tar`] where the writer refuses a member.
    pub fn of(entries: &[Present]) -> Result<Self, Error> {
        let mut named: BTreeSet<&str> = BTreeSet::new();
        let mut files: BTreeSet<&str> = BTreeSet::new();
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        for entry in entries {
            holdable(entry, &files)?;
            if !named.insert(&entry.path) {
                return Err(Error::Twice {
                    path: entry.path.clone(),
                });
            }
            if matches!(entry.kind, Kind::File(_) | Kind::HardLink(_)) {
                files.insert(&entry.path);
            }
            let directory = format!("{}/", entry.path);
            let header = match &entry.kind {
                Kind::Directory => Header::directory(directory.as_bytes()),
                Kind::File(contents) => Header::file(entry.path.as_bytes(), contents.len() as u64),
                Kind::Symlink(target) => Header::symlink(entry.path.as_bytes(), target.as_bytes()),
                Kind::HardLink(target) => {
                    Header::hard_link(entry.path.as_bytes(), target.as_bytes())
                }
            };
            let header = Header {
                mode: entry.mode,
                uid: u64::from(entry.uid),
                gid: u64::from(entry.gid),
                ..header
            };
            let contents = match &entry.kind {
                Kind::File(contents) => contents.as_slice(),
                Kind::Directory | Kind::Symlink(_) | Kind::HardLink(_) => &[],
            };
            writer.put(&header, &mut { contents }).map_err(Error::Tar)?;
        }
        let bytes = writer.finish().map_err(Error::Tar)?;
        Ok(Self::written(bytes))
    }

    /// A layer of `bytes` as they are, named by their digest.
    fn written(bytes: Vec<u8>) -> Self {
        let digest = digest_of(&bytes);
        Self { bytes, digest }
    }

    /// The tar.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Its digest, and its `diff_id`.
    #[must_use]
    pub fn digest(&self) -> &Digest {
        &self.digest
    }
}

/// Whether `entry` can be a member of a layer whose earlier files are
/// `files`: its path a member's canonical name, a hard link naming one of
/// them, no extended attribute and nothing set-ID but a directory.
fn holdable(entry: &Present, files: &BTreeSet<&str>) -> Result<(), Error> {
    let path = &entry.path;
    let canonical = Name::read(path.as_bytes(), Form::Canonical, Bounds::default())
        .is_ok_and(|name| name.as_bytes() == path.as_bytes());
    if !canonical {
        return Err(Error::Path {
            path: path.escape_default().to_string(),
        });
    }
    if let Kind::HardLink(target) = &entry.kind
        && !files.contains(target.as_str())
    {
        return Err(Error::Unlinked {
            path: path.clone(),
            target: target.clone(),
        });
    }
    if !entry.xattrs.is_empty() {
        return Err(Error::Attributes { path: path.clone() });
    }
    // A directory set-group-ID hands its group on and raises nothing
    // (decision 0325); a file set-ID raises a privilege.
    let set_id = entry.mode & 0o6000;
    if set_id != 0 && entry.kind != Kind::Directory {
        return Err(Error::Privileged {
            path: path.clone(),
            mode: entry.mode,
        });
    }
    Ok(())
}

/// The digest of `bytes`, as a descriptor names a blob.
fn digest_of(bytes: &[u8]) -> Digest {
    Digest::from(standard(Standard::OciDescriptor, bytes))
}

/// What an image runs, and as whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// The program and its arguments, the program by its absolute path.
    pub entry_point: Vec<String>,
    /// The user it runs as, by number: never root, as Pod Security's
    /// `restricted` profile asks and a runtime can check by the number
    /// alone.
    pub user: NonZeroU32,
    /// The group it runs as, by number.
    pub group: u32,
}

/// An image: its layers, the first laid first, and its configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image<'a> {
    /// Its layers, the base first: a layer two images share is the same
    /// blob in each.
    pub layers: Vec<&'a Layer>,
    /// What it runs, and as whom.
    pub configuration: Configuration,
}

/// A blob of a layout, and its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Blob {
    /// Its bytes.
    bytes: Vec<u8>,
    /// Its digest.
    digest: Digest,
}

impl Blob {
    /// The blob `bytes` are.
    fn of(bytes: Vec<u8>) -> Self {
        Self {
            digest: digest_of(&bytes),
            bytes,
        }
    }

    /// Its descriptor, of `media_type`, with `annotations`.
    fn descriptor(&self, media_type: &'static str) -> Described {
        Described {
            media_type: media_type.to_owned(),
            digest: self.digest.to_string(),
            size: self.bytes.len() as u64,
            annotations: BTreeMap::new(),
        }
    }
}

/// A descriptor as the specification writes and reads one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Described {
    /// What it describes.
    #[serde(rename = "mediaType")]
    media_type: String,
    /// Its digest.
    digest: String,
    /// Its size in bytes.
    size: u64,
    /// What else is said of it: an index's entry, its reference name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: BTreeMap<String, String>,
}

/// An image's configuration, as the specification writes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configured {
    /// The architecture it runs on.
    architecture: String,
    /// The operating system.
    os: String,
    /// What it runs, and as whom.
    config: Runs,
    /// Its layers, by the digests of their contents.
    rootfs: Root,
}

/// The execution parameters of an image's configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Runs {
    /// The program and its arguments.
    #[serde(rename = "Entrypoint")]
    entry_point: Vec<String>,
    /// `<user>:<group>`, by number.
    #[serde(rename = "User")]
    user: String,
}

/// The layers of an image's configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    /// `layers`, the one type the specification defines.
    #[serde(rename = "type")]
    kind: String,
    /// Each layer's digest of its contents, the first laid first.
    diff_ids: Vec<String>,
}

/// A manifest, as the specification writes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifested {
    /// The schema's version.
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    /// What it is.
    #[serde(rename = "mediaType")]
    media_type: String,
    /// The configuration.
    config: Described,
    /// The layers, the first laid first.
    layers: Vec<Described>,
}

/// An image layout's index, as the specification writes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Indexed {
    /// The schema's version.
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    /// What it is.
    #[serde(rename = "mediaType")]
    media_type: String,
    /// Each image's manifest, named by its reference name.
    manifests: Vec<Described>,
}

/// What `oci-layout` says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Version {
    /// The layout's version.
    #[serde(rename = "imageLayoutVersion")]
    image_layout_version: String,
}

/// The canonical JSON of `value`, the document `what` (RFC 8785): the
/// same value, the same bytes.
fn canonical<T: Serialize>(what: &'static str, value: &T) -> Result<Vec<u8>, Error> {
    atomos_json::canonical::to_vec(value).map_err(|source| Error::Json { what, source })
}

/// What one image of a layout is: its reference name, and its manifest,
/// configuration and layers by their digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed {
    /// Its reference name in the layout's index.
    pub name: String,
    /// Its manifest's digest: what names the image.
    pub manifest: Digest,
    /// Its configuration's digest.
    pub configuration: Digest,
    /// Its layers' digests, the first laid first.
    pub layers: Vec<Digest>,
}

/// An image layout of several images, each under its reference name, in
/// the order given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout<'a> {
    /// The images, by their reference names.
    images: Vec<(String, Image<'a>)>,
}

/// An image layout written as one tar archive: its bytes, their digest, and
/// what each image of it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    /// The archive.
    pub bytes: Vec<u8>,
    /// Its digest.
    pub digest: Digest,
    /// Each image, in the index's order.
    pub images: Vec<Packed>,
}

impl Archive {
    /// The archive of a layout as [`Layout::archive`] wrote it, read back:
    /// its digest, and what each image of it is -- every blob it names held
    /// to its digest ([`read`]), and every layer read by its tar's headers
    /// alone ([`crate::layer::read_tar_headers`]), its files' contents
    /// never held.
    ///
    /// # Errors
    ///
    /// As [`read`].
    pub fn read(bytes: Vec<u8>) -> Result<Self, Error> {
        let images = images(&bytes, false)?
            .into_iter()
            .map(|image| Packed {
                name: image.name,
                manifest: image.manifest,
                configuration: image.configuration_digest,
                layers: image.layers.into_iter().map(|(digest, _)| digest).collect(),
            })
            .collect();
        Ok(Self {
            digest: digest_of(&bytes),
            bytes,
            images,
        })
    }
}

impl<'a> Layout<'a> {
    /// The layout of `images`, each under its reference name.
    #[must_use]
    pub fn new(images: Vec<(String, Image<'a>)>) -> Self {
        Self { images }
    }

    /// The layout written as one tar archive: `oci-layout`, `index.json`,
    /// and each blob once under `blobs/sha256/`, in the order of their
    /// names -- the same images, the same bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Named`] for two images under one name,
    /// [`Error::Unstartable`] for one whose entry point is no program by its
    /// absolute path, [`Error::Json`] and [`Error::Tar`] where a document or
    /// a member cannot be written.
    pub fn archive(&self) -> Result<Archive, Error> {
        let mut blobs: BTreeMap<String, &[u8]> = BTreeMap::new();
        let mut documents: Vec<Blob> = Vec::new();
        let mut manifests = Vec::new();
        let mut images = Vec::new();
        let mut names = BTreeSet::new();
        for (name, image) in &self.images {
            if !names.insert(name.as_str()) {
                return Err(Error::Named { name: name.clone() });
            }
            let entry_point = &image.configuration.entry_point;
            if !entry_point
                .first()
                .is_some_and(|program| program.starts_with('/'))
            {
                return Err(Error::Unstartable {
                    name: name.clone(),
                    entry_point: entry_point.clone(),
                });
            }
            let (configuration, manifest) = image.documents()?;
            let mut described = manifest.descriptor(MANIFEST);
            described
                .annotations
                .insert(REFERENCE_NAME.to_owned(), name.clone());
            manifests.push(described);
            images.push(Packed {
                name: name.clone(),
                manifest: manifest.digest.clone(),
                configuration: configuration.digest.clone(),
                layers: (image.layers.iter())
                    .map(|layer| layer.digest.clone())
                    .collect(),
            });
            for layer in &image.layers {
                blobs.insert(layer.digest.encoded().to_owned(), &layer.bytes);
            }
            documents.extend([configuration, manifest]);
        }
        for document in &documents {
            blobs.insert(document.digest.encoded().to_owned(), &document.bytes);
        }
        let index = canonical(
            "index",
            &Indexed {
                schema_version: SCHEMA_VERSION,
                media_type: INDEX.to_owned(),
                manifests,
            },
        )?;
        let version = canonical(
            "layout version",
            &Version {
                image_layout_version: LAYOUT_VERSION.to_owned(),
            },
        )?;
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        let mut put = |header: Header<'_>, mut contents: &[u8]| {
            writer.put(&header, &mut contents).map_err(Error::Tar)
        };
        put(Header::directory(b"blobs/"), &[])?;
        put(Header::directory(format!("{BLOBS}/").as_bytes()), &[])?;
        for (encoded, bytes) in &blobs {
            let name = format!("{BLOBS}/{encoded}");
            put(Header::file(name.as_bytes(), bytes.len() as u64), bytes)?;
        }
        put(
            Header::file(INDEX_FILE.as_bytes(), index.len() as u64),
            &index,
        )?;
        put(
            Header::file(LAYOUT_FILE.as_bytes(), version.len() as u64),
            &version,
        )?;
        let bytes = writer.finish().map_err(Error::Tar)?;
        Ok(Archive {
            digest: digest_of(&bytes),
            bytes,
            images,
        })
    }
}

impl Image<'_> {
    /// Its configuration and its manifest, each a blob.
    fn documents(&self) -> Result<(Blob, Blob), Error> {
        let configured = Configured {
            architecture: ARCHITECTURE.to_owned(),
            os: OS.to_owned(),
            config: Runs {
                entry_point: self.configuration.entry_point.clone(),
                user: format!("{}:{}", self.configuration.user, self.configuration.group),
            },
            rootfs: Root {
                kind: "layers".to_owned(),
                diff_ids: (self.layers.iter())
                    .map(|layer| layer.digest.to_string())
                    .collect(),
            },
        };
        let configuration = Blob::of(canonical("configuration", &configured)?);
        let manifested = Manifested {
            schema_version: SCHEMA_VERSION,
            media_type: MANIFEST.to_owned(),
            config: configuration.descriptor(CONFIGURATION),
            layers: (self.layers.iter())
                .map(|layer| Described {
                    media_type: LAYER.to_owned(),
                    digest: layer.digest.to_string(),
                    size: layer.bytes.len() as u64,
                    annotations: BTreeMap::new(),
                })
                .collect(),
        };
        let manifest = Blob::of(canonical("manifest", &manifested)?);
        Ok((configuration, manifest))
    }
}

/// One image of a layout, as [`read`] reads it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// Its reference name.
    pub name: String,
    /// Its manifest's digest.
    pub manifest: Digest,
    /// Its configuration's digest.
    pub configuration_digest: Digest,
    /// What it runs, and as whom.
    pub configuration: Configuration,
    /// Its layers, the first laid first: each by its digest, with its
    /// entries as [`crate::layer`] reads them.
    pub layers: Vec<(Digest, Vec<Entry>)>,
}

/// An image layout atomos wrote, read back from its archive: every image of
/// its index, in the index's order, each blob held to its digest and named
/// by an image, each layer read through [`crate::layer`] out of what one
/// layout may unpack to.
///
/// # Errors
///
/// [`Error::Unread`] for an archive that is no layout as [`Layout::archive`]
/// writes one -- a member it does not write, a blob that does not hash to
/// its name, is missing or no image names, a document that does not parse
/// or another architecture's -- and [`Error::Layer`] for a layer that does
/// not read.
pub fn read(archive: &[u8]) -> Result<Vec<Read>, Error> {
    images(archive, true)
}

/// The images of the layout `archive`, as [`read`] reads them, each layer
/// read once whatever number of images it is a layer of -- a shared base
/// is read, and counted against what one layout may unpack to, once --
/// and its entries kept where `entries` asks them, and else read by its
/// headers alone.
fn images(archive: &[u8], entries: bool) -> Result<Vec<Read>, Error> {
    let members = members(archive)?;
    let document = |name: &str| {
        members.get(name).ok_or_else(|| Error::Unread {
            why: format!("it holds no {name}"),
        })
    };
    let version: Version = parsed("oci-layout", document(LAYOUT_FILE)?)?;
    if version.image_layout_version != LAYOUT_VERSION {
        return unread(format!(
            "it is a layout of version {:?}, and {LAYOUT_VERSION} is read",
            version.image_layout_version
        ));
    }
    let index: Indexed = parsed(INDEX_FILE, document(INDEX_FILE)?)?;
    if index.schema_version != SCHEMA_VERSION || index.media_type != INDEX {
        return unread("its index is of another schema or type".to_owned());
    }
    let mut names = BTreeSet::new();
    let mut read = Vec::with_capacity(index.manifests.len());
    let mut allowance = Allowance::whole();
    let mut decoded: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
    let mut blobs_named = BTreeSet::new();
    for entry in &index.manifests {
        let Some(name) = entry.annotations.get(REFERENCE_NAME) else {
            return unread(format!(
                "its index names {} by no reference name",
                entry.digest
            ));
        };
        if !names.insert(name.clone()) {
            return unread(format!("its index names two images {name:?}"));
        }
        let (manifest, bytes) = blob((&members, &mut blobs_named), entry, MANIFEST)?;
        let manifested: Manifested = parsed("manifest", bytes)?;
        if manifested.schema_version != SCHEMA_VERSION || manifested.media_type != MANIFEST {
            return unread(format!(
                "the manifest {manifest} is of another schema or type"
            ));
        }
        let (configuration_digest, bytes) = blob(
            (&members, &mut blobs_named),
            &manifested.config,
            CONFIGURATION,
        )?;
        let configured: Configured = parsed("configuration", bytes)?;
        let configuration = configured.held(&manifested.layers)?;
        let mut layers = Vec::with_capacity(manifested.layers.len());
        for described in &manifested.layers {
            let (digest, bytes) = blob((&members, &mut blobs_named), described, LAYER)?;
            let kept = if let Some(kept) = decoded.get(&digest.to_string()) {
                kept.clone()
            } else {
                // By its headers alone where its entries are not kept: a
                // tar, each name held to the reader's bounds, its contents
                // never held.
                let reading = if entries {
                    layer::read_tar
                } else {
                    layer::read_tar_headers
                };
                let read = reading(bytes, &mut allowance).map_err(|source| Error::Layer {
                    digest: digest.to_string(),
                    source,
                })?;
                let kept = if entries { read } else { Vec::new() };
                decoded.insert(digest.to_string(), kept.clone());
                kept
            };
            layers.push((digest, kept));
        }
        read.push(Read {
            name: name.clone(),
            manifest,
            configuration_digest,
            configuration,
            layers,
        });
    }
    // Every blob is one an image names: none rides along unread.
    let unnamed = (members.keys()).find(|name| {
        (name.strip_prefix(BLOBS))
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|encoded| !encoded.is_empty())
            && !blobs_named.contains(name.as_str())
    });
    if let Some(unnamed) = unnamed {
        return unread(format!("it holds {unnamed:?}, which no image names"));
    }
    Ok(read)
}

/// The blob `described` names among `members`, of `media_type`: held to its
/// digest and its size, and its member's name kept among those `named`.
fn blob<'m>(
    (members, named): (&'m BTreeMap<String, Vec<u8>>, &mut BTreeSet<String>),
    described: &Described,
    media_type: &str,
) -> Result<(Digest, &'m [u8]), Error> {
    if described.media_type != media_type {
        return unread(format!(
            "a descriptor of {} is {:?}, where {media_type:?} is read",
            described.digest, described.media_type
        ));
    }
    let digest = Digest::read(&described.digest).map_err(|refused| Error::Unread {
        why: atomos_error::said(&refused),
    })?;
    let name = format!("{BLOBS}/{}", digest.encoded());
    let bytes = members.get(&name).ok_or_else(|| Error::Unread {
        why: format!("it holds no blob {digest}"),
    })?;
    named.insert(name);
    if !digest.names(bytes) || bytes.len() as u64 != described.size {
        return unread(format!(
            "its blob {digest} is not the blob its name and size say"
        ));
    }
    Ok((digest, bytes.as_slice()))
}

impl Configured {
    /// What it runs, held to what this writes: this machine's architecture
    /// and operating system, a layer of its manifest for every layer it
    /// names, in order, and a user that is a number, never root, with a
    /// group that is one.
    fn held(self, layers: &[Described]) -> Result<Configuration, Error> {
        if self.architecture != ARCHITECTURE || self.os != OS || self.rootfs.kind != "layers" {
            return unread(format!(
                "a configuration is of {}/{}, where {ARCHITECTURE}/{OS} is read",
                self.architecture, self.os
            ));
        }
        let manifested = layers.iter().map(|layer| &layer.digest);
        if !self.rootfs.diff_ids.iter().eq(manifested) {
            return unread("a configuration names other layers than its manifest".to_owned());
        }
        // By number, as the writer writes it: `+1` and `01` are numbers to
        // Rust's reading, and to no runtime the same user.
        let user = (self.config.user.split_once(':'))
            .and_then(|(user, group)| {
                Some((user.parse::<NonZeroU32>().ok()?, group.parse::<u32>().ok()?))
            })
            .filter(|(user, group)| format!("{user}:{group}") == self.config.user);
        let Some((user, group)) = user else {
            return unread(format!(
                "a configuration's user {:?} is no user and group by number, the user not root",
                self.config.user
            ));
        };
        Ok(Configuration {
            entry_point: self.config.entry_point,
            user,
            group,
        })
    }
}

/// Every member of a layout's archive, by its name: its directories, and
/// each file's contents -- each file a document or a blob, never any other.
fn members(archive: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    let limits = Limits {
        metadata_bytes: 1 << 20,
        ..Limits::default()
    };
    let mut reader = tar::Reader::bounded(archive, limits);
    let mut members = BTreeMap::new();
    loop {
        let member = reader.next_member().map_err(|refused| Error::Unread {
            why: atomos_error::said(&refused),
        })?;
        let Some(member) = member else {
            return Ok(members);
        };
        let name = String::from_utf8(member.name.clone()).map_err(|_| Error::Unread {
            why: format!("a member is named {}", member.name.escape_ascii()),
        })?;
        let named_blob = (name.strip_prefix(BLOBS))
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|encoded| {
                encoded.len() == 64 && encoded.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
        let contents = match (member.kind, name.as_str()) {
            (TarKind::Directory, "blobs/" | "blobs/sha256/") => Vec::new(),
            (TarKind::Regular, LAYOUT_FILE | INDEX_FILE) if !member.sparse => {
                reader.contents(DOCUMENT).map_err(|refused| Error::Unread {
                    why: atomos_error::said(&refused),
                })?
            }
            (TarKind::Regular, _) if named_blob && !member.sparse => {
                reader.contents(u64::MAX).map_err(|refused| Error::Unread {
                    why: atomos_error::said(&refused),
                })?
            }
            _ => {
                return unread(format!(
                    "it holds {name:?}, which no layout of atomos's does"
                ));
            }
        };
        if members.insert(name.clone(), contents).is_some() {
            return unread(format!("it holds {name:?} twice"));
        }
    }
}

/// `bytes` read as the document `what`.
fn parsed<T: serde::de::DeserializeOwned>(what: &str, bytes: &[u8]) -> Result<T, Error> {
    if bytes.len() as u64 > DOCUMENT {
        return unread(format!("its {what} is larger than a document may be"));
    }
    atomos_json::from_slice(bytes).map_err(|refused| Error::Unread {
        why: format!(
            "its {what} does not parse: {} at line {}, column {}",
            refused.fault(),
            refused.line(),
            refused.column()
        ),
    })
}

/// The refusal [`Error::Unread`], saying `why`.
fn unread<T>(why: String) -> Result<T, Error> {
    Err(Error::Unread { why })
}

#[cfg(test)]
mod tests;
