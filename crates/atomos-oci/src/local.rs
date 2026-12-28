// SPDX-License-Identifier: Apache-2.0

//! An image of the computer that builds: its name as its container tool
//! knows it, and the archive the tool saves it as (Q-709; [decision 0371]
//! point 3).
//!
//! A person's own software reaches atomos as a finished image, and one built
//! on their own computer is taken from the container tool that built it --
//! Podman, else Docker -- by its name, never built by atomos. What the tool
//! hands over is one tar on its standard output, which this module reads:
//!
//! - **The name** ([`Name`]) is an image reference as the crate's one reader
//!   of them reads it ([`crate::reference::Reference`], the distribution
//!   specification's grammar, which both tools implement), restricted: a tag
//!   written, and no digest. The tag is how the person's build named what it
//!   made, and the digest is what atomos finds and says, never what a person
//!   writes for an image they rebuild. The tool is asked by the name as
//!   written, and resolves it in its own storage as it does for its own
//!   commands -- `shop:1.4` as Docker's `docker.io/library/shop:1.4` or
//!   Podman's `localhost/shop:1.4` -- so a name with no host is taken too:
//!   nothing here ever reads a registry, and Podman and Docker are asked only
//!   what they hold. Nothing in it can be read as an option of the tool's:
//!   it begins with a letter or a digit.
//! - **The archive** ([`read`]) is an OCI image layout (the image
//!   specification's "Image Layout", 1.0.0) in one tar: an `oci-layout`, an
//!   `index.json` and every blob under `blobs/sha256/`. `podman save --format
//!   oci-archive` writes exactly that; `docker save` writes it from Docker 25
//!   on, with its own older description of the same image beside it
//!   (`manifest.json`, `repositories`, and a directory and a `.json` per
//!   layer and image named by a hexadecimal ID), which names the same blobs
//!   and is not read, its bytes counted with the image's. An archive with
//!   only that older description -- Docker before 25 -- is refused naming the
//!   version.
//!
//! Every blob is held to the digest its name says while it is read, handed
//! to the caller to keep, and counted against one allowance for the whole
//! image ([`crate::layer::Allowance`]), the bound a fetched image is held to:
//! a tool's archive is somebody else's bytes as much as a registry's answer
//! is. The image chosen is the one for the machine atomos builds for
//! ([`crate::manifest::ARCHITECTURE`]); an image for another is refused,
//! naming what it is for.
//!
//! [decision 0371]: ../../../docs/decisions/0371-the-image-store.md

use std::collections::BTreeMap;
use std::io::Read;

use atomos_archive::tar::Kind;
use atomos_archive_read::tar;
use serde::Deserialize;

use crate::digest::{self, Digest};
use crate::layer::{self, Allowance};
use crate::manifest::{self, ARCHITECTURE, Descriptor, Document, OS};
use crate::reference::{Reference, Version};

/// The most a document of the archive may be -- its `oci-layout`, its
/// `index.json`, a manifest, an index, an image's configuration -- read into
/// memory whole: the four mebibytes the distribution specification lets a
/// registry refuse a manifest past, and more than any configuration holds.
pub const DOCUMENT_BYTES: u64 = 4 << 20;

/// The most the documents the archive holds may be together, held until
/// the index says which of the blobs they are: the index comes after the
/// blobs in both tools' archives. A blob is held as a document where it is
/// one -- a JSON object, its first byte past white space `{` -- and a layer,
/// a tar or its compression, never begins so.
pub const DOCUMENTS_BYTES: u64 = 64 << 20;

/// The layout version the image specification defines, the one `oci-layout`
/// says.
const LAYOUT_VERSION: &str = "1.0.0";

/// Where the blobs are, by their algorithm: atomos reads SHA-256 digests.
const BLOBS: &str = "blobs/sha256/";

/// What `docker save` writes beside the layout from Docker 25 on, and alone
/// before: its own older description of the same image, naming the same
/// blobs -- with what [`docker_description`] knows by its ID.
const DOCKER_DESCRIPTIONS: [&str; 2] = ["manifest.json", "repositories"];

/// What follows an ID of Docker's older description: the ID's `.json`, the
/// directory of a layer and what it holds.
const DOCKER_BY_ID: [&str; 6] = [".json", "", "/", "/VERSION", "/json", "/layer.tar"];

/// How long an ID of Docker's older description is: SHA-256, in hexadecimal.
const DOCKER_ID: usize = 64;

/// An image's name as the container tool of the computer that builds knows
/// it: `shop:1.4`, `localhost/shop:1.4`, `registry.example.org/team/shop:1.4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// As it was written, which is how the tool is asked for it.
    written: String,
}

/// Why a name is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{written:?} is not the name of an image of this computer: {why}")]
pub struct Unnamed {
    /// What was written.
    pub written: String,
    /// What is wrong with it, and where there is one, the command that
    /// mends it.
    pub why: String,
}

impl Name {
    /// Read a name as a person writes it, with its tag.
    ///
    /// # Errors
    ///
    /// [`Unnamed`], saying what is wrong.
    pub fn read(written: &str) -> Result<Self, Unnamed> {
        let refuse = |why: String| {
            Err(Unnamed {
                written: written.to_owned(),
                why,
            })
        };
        // The one reader of the grammar, then what a name of this computer
        // may not leave to it.
        let (reference, as_written) = match Reference::read_written(written) {
            Ok(read) => read,
            Err(error) => return refuse(error.why.to_owned()),
        };
        if let Version::Digest(_) = &reference.version {
            return refuse(
                "it names a digest, and the digest of an image of this computer is the one \
                 atomos finds and says, not one written: name it by its tag"
                    .to_owned(),
            );
        }
        if !as_written.tag {
            return refuse(
                "it names no tag, and the tag is how the build that made it named it: \
                 `<name>:<tag>`"
                    .to_owned(),
            );
        }
        // A name with no host, or Docker Hub's, is taken as written: the
        // tool resolves it in its own storage -- `shop:1.4` is what `docker
        // build -t` and `podman build -t` are most often given -- and nothing
        // here ever reads a registry; the image is pinned by the digest
        // atomos takes all the same.
        Ok(Self {
            written: written.to_owned(),
        })
    }

    /// The name as it was written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.written
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.written)
    }
}

/// An image read from a tool's archive: what names it, and what it says of
/// itself. Its blobs were handed to the caller as they were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// The digest of the image's manifest for the machine atomos builds
    /// for: what names the image wherever atomos takes it.
    pub manifest: Digest,
    /// What the archive's index names, where it is not the manifest: the
    /// index of an image saved for several machines.
    pub index: Option<Digest>,
    /// The digest of its configuration: the image's ID, as `podman images`
    /// and `docker images` show it.
    pub configuration: Digest,
    /// When it was made, as its configuration says (RFC 3339), where it says.
    pub created: Option<String>,
    /// How many layers it has.
    pub layers: usize,
    /// How many bytes its blobs are, every one the archive held together.
    pub size: u64,
}

/// Why an archive is no image to take.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The tar itself cannot be read.
    #[error("the saved image is no tar archive that can be read")]
    Archive(#[from] tar::Error),
    /// A member the layout does not have.
    #[error(
        "the saved image holds {name:?}, which {why}; an OCI image layout holds `oci-layout`, \
         `index.json` and its blobs under `blobs/sha256/`"
    )]
    Member {
        /// The member's name, escaped.
        name: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// A member written twice.
    #[error("the saved image holds {name:?} twice")]
    Repeated {
        /// The member's name, escaped.
        name: String,
    },
    /// Only Docker's older description: Docker before 25.
    #[error(
        "the saved image holds no `index.json`, only Docker's older `manifest.json`: it was \
         written by a Docker older than 25. atomos reads the OCI image layout, which `docker \
         save` writes from Docker 25 on and `podman save --format oci-archive` writes"
    )]
    Older,
    /// A part of the layout missing.
    #[error("the saved image holds no `{0}`, which every OCI image layout has")]
    Missing(&'static str),
    /// A layout of another version.
    #[error(
        "the saved image's `oci-layout` says version {0:?}; atomos reads the OCI image layout \
         {LAYOUT_VERSION}"
    )]
    Version(String),
    /// A document that does not parse.
    #[error("the saved image's {what} does not parse: {why} at line {line}, column {column}")]
    Malformed {
        /// Which document.
        what: &'static str,
        /// The kind of fault.
        why: &'static str,
        /// Where, from 1.
        line: usize,
        /// Where, from 1.
        column: usize,
    },
    /// A document larger than one may be, or no JSON object.
    #[error(
        "the saved image's {what} ({size} bytes) is no JSON object of at most {DOCUMENT_BYTES} \
         bytes, which a document is"
    )]
    Document {
        /// Which document.
        what: String,
        /// Its size.
        size: u64,
    },
    /// More documents than may be held together.
    #[error(
        "the saved image holds more than {DOCUMENTS_BYTES} bytes of documents, which no image \
         needs"
    )]
    Documents,
    /// The index names no image or several.
    #[error(
        "the saved image's index names {0} images; the tool was asked for one, by its name \
         and tag"
    )]
    Images(usize),
    /// A blob that is not what its name says.
    #[error("the saved image's blob {name:?}")]
    Blob {
        /// The member's name, escaped.
        name: String,
        /// Why.
        #[source]
        source: digest::Error,
    },
    /// A document of a kind or a form that is not an image's.
    #[error("the saved image's {what}")]
    Unreadable {
        /// Which document.
        what: &'static str,
        /// Why.
        #[source]
        source: manifest::Error,
    },
    /// A blob the image names and the archive does not hold.
    #[error("the saved image names its {what} {digest} and does not hold it")]
    Absent {
        /// What it is: the manifest, the configuration, a layer.
        what: &'static str,
        /// Its digest.
        digest: String,
    },
    /// A blob of another size than the image names.
    #[error("the saved image names its {what} {digest} as {declared} bytes, and holds {held}")]
    Size {
        /// What it is.
        what: &'static str,
        /// Its digest.
        digest: String,
        /// The size the image names.
        declared: u64,
        /// The size the archive holds.
        held: u64,
    },
    /// An image for another machine.
    #[error(
        "the image is for {found}; atomos builds for {ARCHITECTURE}/{OS}, so the image is built \
         for it: `--platform {OS}/{ARCHITECTURE}` asks the tool for that build"
    )]
    Platform {
        /// What it is for, escaped.
        found: String,
    },
    /// A digest that is not one.
    #[error("the saved image names its {what} by a digest that is not one")]
    Digest {
        /// What it names.
        what: &'static str,
        /// Why.
        #[source]
        source: digest::Error,
    },
    /// An index whose entry for the machine names another index.
    #[error(
        "the saved image's index names another index for {ARCHITECTURE}/{OS}, which atomos \
         does not follow"
    )]
    Nested,
    /// The image is larger than one may be.
    #[error(
        "the saved image is more than {} MiB, all its blobs together, the most atomos holds of \
         one image, fetched or saved",
        layer::UNPACKED >> 20
    )]
    Large,
}

/// What an archive's `oci-layout` says.
#[derive(Deserialize)]
struct Layout {
    #[serde(rename = "imageLayoutVersion")]
    version: String,
}

/// What an image's configuration says of itself, as far as atomos says it.
#[derive(Deserialize)]
struct Configuration {
    architecture: String,
    os: String,
    #[serde(default)]
    created: Option<String>,
}

/// What the archive held, read.
#[derive(Default)]
struct Held {
    /// The layout's version, as read.
    layout: Option<Vec<u8>>,
    /// The index, as read.
    index: Option<Vec<u8>>,
    /// Whether Docker's older description was there.
    older: bool,
    /// Every blob by its digest: its size, and its bytes where it is a
    /// document.
    blobs: BTreeMap<String, (u64, Option<Vec<u8>>)>,
    /// What the held documents are together.
    documents: u64,
    /// Every blob's bytes together.
    size: u64,
}

/// Read the archive a tool saved an image as, handing each blob to `keep`
/// once it is held to its digest.
///
/// # Errors
///
/// [`Error`], naming the member, the document or the blob.
pub fn read(archive: impl Read, keep: &mut dyn FnMut(&Digest, &[u8])) -> Result<Saved, Error> {
    let held = members(archive, keep)?;
    let index = held.index.as_deref().ok_or(if held.older {
        Error::Older
    } else {
        Error::Missing("index.json")
    })?;
    let layout = held.layout.as_deref().ok_or(Error::Missing("oci-layout"))?;
    let layout: Layout = parsed("oci-layout", layout)?;
    if layout.version != LAYOUT_VERSION {
        return Err(Error::Version(crate::escaped(&layout.version)));
    }
    let index: manifest::Index = parsed("index.json", index)?;
    // Two tags of one image are one image: what is named is the digest.
    let mut named: Vec<&Descriptor> = Vec::new();
    for descriptor in &index.manifests {
        if !named.iter().any(|seen| seen.digest == descriptor.digest) {
            named.push(descriptor);
        }
    }
    let [descriptor] = named.as_slice() else {
        return Err(Error::Images(named.len()));
    };
    let (named_document, named_digest) = document(&held, descriptor, "manifest")?;
    let (manifest, manifest_digest, index_digest) = match named_document {
        Document::Manifest(manifest) => (manifest, named_digest, None),
        Document::Index(inner) => {
            let entry = inner
                .for_this_machine()
                .map_err(|source| Error::Unreadable {
                    what: "index",
                    source,
                })?;
            match document(&held, entry, "manifest")? {
                (Document::Manifest(manifest), digest) => (manifest, digest, Some(named_digest)),
                (Document::Index(_), _) => return Err(Error::Nested),
            }
        }
    };
    let configuration = blob(&held, &manifest.config, "configuration")?;
    let said: Configuration = parsed(
        "configuration",
        configuration.ok_or_else(|| Error::Document {
            what: "configuration".to_owned(),
            size: manifest.config.size,
        })?,
    )?;
    if said.architecture != ARCHITECTURE || said.os != OS {
        return Err(Error::Platform {
            found: crate::escaped(&format!("{}/{}", said.architecture, said.os)),
        });
    }
    for layer in &manifest.layers {
        blob(&held, layer, "layer")?;
    }
    Ok(Saved {
        manifest: manifest_digest,
        index: index_digest,
        configuration: digest_of(&manifest.config, "configuration")?,
        created: said.created.map(|created| crate::escaped(&created)),
        layers: manifest.layers.len(),
        size: held.size,
    })
}

/// Every member of the archive, read: the blobs held to their digests and
/// handed to `keep`, the documents kept.
fn members(archive: impl Read, keep: &mut dyn FnMut(&Digest, &[u8])) -> Result<Held, Error> {
    let mut reader = tar::Reader::new(archive);
    let mut held = Held::default();
    let mut allowance = Allowance::whole();
    while let Some(member) = reader.next_member()? {
        let raw = String::from_utf8_lossy(&member.name);
        let name = raw.strip_prefix("./").unwrap_or(&raw).to_owned();
        let shown = crate::escaped(&name);
        let refuse = |why| Error::Member {
            name: shown.clone(),
            why,
        };
        if docker_description(&name) {
            // Not read, and as much the image's bytes as a blob.
            allowance.admit(member.size).map_err(|_| Error::Large)?;
            held.older = true;
            continue;
        }
        match member.kind {
            Kind::Directory => {
                let directory = name.trim_end_matches('/');
                if !matches!(directory, "" | "blobs" | "blobs/sha256") {
                    return Err(refuse("is a directory the layout does not have"));
                }
            }
            Kind::Regular => {
                if let Some(encoded) = name.strip_prefix(BLOBS) {
                    let digest = Digest::read(&format!("sha256:{encoded}"))
                        .map_err(|_| refuse("is no blob's name, `sha256:` and its digest"))?;
                    if held.blobs.contains_key(&digest.to_string()) {
                        return Err(Error::Repeated { name: shown });
                    }
                    allowance.admit(member.size).map_err(|_| Error::Large)?;
                    let bytes = digest::verified(&digest, reader.contents(member.size)?).map_err(
                        |source| Error::Blob {
                            name: shown.clone(),
                            source,
                        },
                    )?;
                    keep(&digest, &bytes);
                    held.size += member.size;
                    let document = member.size <= DOCUMENT_BYTES
                        && bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{');
                    if document {
                        held.documents += member.size;
                        if held.documents > DOCUMENTS_BYTES {
                            return Err(Error::Documents);
                        }
                    }
                    held.blobs
                        .insert(digest.to_string(), (member.size, document.then_some(bytes)));
                } else if name == "oci-layout" || name == "index.json" {
                    let place = if name == "oci-layout" {
                        &mut held.layout
                    } else {
                        &mut held.index
                    };
                    if place.is_some() {
                        return Err(Error::Repeated { name: shown });
                    }
                    if member.size > DOCUMENT_BYTES {
                        return Err(Error::Document {
                            what: shown,
                            size: member.size,
                        });
                    }
                    *place = Some(reader.contents(member.size)?);
                } else {
                    return Err(refuse("is a file the layout does not have"));
                }
            }
            _ => return Err(refuse("is neither a file nor a directory")),
        }
    }
    Ok(held)
}

/// Whether the member `name` is of Docker's older description: its two
/// files, an ID's `.json`, or an ID's directory and what it holds.
fn docker_description(name: &str) -> bool {
    if DOCKER_DESCRIPTIONS.contains(&name) {
        return true;
    }
    let (Some(id), Some(rest)) = (name.get(..DOCKER_ID), name.get(DOCKER_ID..)) else {
        return false;
    };
    id.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && DOCKER_BY_ID.contains(&rest)
}

/// The document a descriptor names, read as what it says it is, with its
/// digest.
fn document(
    held: &Held,
    descriptor: &Descriptor,
    what: &'static str,
) -> Result<(Document, Digest), Error> {
    let bytes = blob(held, descriptor, what)?.ok_or_else(|| Error::Document {
        what: what.to_owned(),
        size: descriptor.size,
    })?;
    let document = manifest::read(&descriptor.media_type, bytes)
        .map_err(|source| Error::Unreadable { what, source })?;
    Ok((document, digest_of(descriptor, what)?))
}

/// The blob a descriptor names, held to the size it names: its bytes where
/// it was small enough to keep as a document.
fn blob<'h>(
    held: &'h Held,
    descriptor: &Descriptor,
    what: &'static str,
) -> Result<Option<&'h [u8]>, Error> {
    let digest = digest_of(descriptor, what)?;
    let Some((size, bytes)) = held.blobs.get(&digest.to_string()) else {
        return Err(Error::Absent {
            what,
            digest: digest.to_string(),
        });
    };
    if *size != descriptor.size {
        return Err(Error::Size {
            what,
            digest: digest.to_string(),
            declared: descriptor.size,
            held: *size,
        });
    }
    Ok(bytes.as_deref())
}

/// A descriptor's digest, read.
fn digest_of(descriptor: &Descriptor, what: &'static str) -> Result<Digest, Error> {
    Digest::read(&descriptor.digest).map_err(|source| Error::Digest { what, source })
}

/// A document of the layout's own, parsed: said by where and by what kind of
/// fault, never by the parser's words, which quote what they read.
fn parsed<'a, T: Deserialize<'a>>(what: &'static str, bytes: &'a [u8]) -> Result<T, Error> {
    atomos_json::from_slice(bytes).map_err(|source| Error::Malformed {
        what,
        why: source.fault(),
        line: source.line(),
        column: source.column(),
    })
}
