// SPDX-License-Identifier: Apache-2.0

//! What a registry answers with, and how to read it.
//!
//! Asking for an image gives back one of two documents, and which one is not
//! something the caller chooses:
//!
//! - an **index**, listing the same image built for several architectures, or
//! - a **manifest**, listing the layers of one of them.
//!
//! So a pull is two round trips in the common case: fetch the index, pick the
//! entry for the architecture we want, fetch that manifest. Treating the first
//! as the second produces a confusing failure — an index has no `layers` —
//! which is why the media type is read rather than assumed.
//!
//! Two formats are in circulation, the OCI one and Docker's older one. They
//! differ in their media types and in nothing this needs, so both are
//! accepted and neither is preferred.

use serde::Deserialize;

/// The architecture atomos builds for. One, deliberately: a second would need
/// a second of everything downstream, and nothing asks for it yet.
pub const ARCHITECTURE: &str = "amd64";

/// The operating system entry that goes with it.
pub const OS: &str = "linux";

/// The media types an index is announced as.
const INDEX_TYPES: &[&str] = &[
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];

/// The media types a manifest is announced as.
const MANIFEST_TYPES: &[&str] = &[
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];

/// Everything a pull will accept, for the `Accept` header.
#[must_use]
pub fn accepted() -> String {
    let mut all: Vec<&str> = INDEX_TYPES.to_vec();
    all.extend_from_slice(MANIFEST_TYPES);
    all.join(", ")
}

/// One thing a registry stores, named by its digest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Descriptor {
    /// What it is.
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// Its digest, which is also its name in the blob store.
    pub digest: String,
    /// How large it is, so a download can be refused before it is made.
    pub size: u64,
    /// Which architecture and operating system it is for, on an index entry.
    #[serde(default)]
    pub platform: Option<Platform>,
}

/// Which machine an index entry is for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Platform {
    /// `amd64`, `arm64`.
    pub architecture: String,
    /// `linux`.
    pub os: String,
}

/// A list of the same image for several machines.
#[derive(Debug, Clone, Deserialize)]
pub struct Index {
    /// One entry per machine.
    pub manifests: Vec<Descriptor>,
}

/// One image: its configuration and its layers, in order.
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    /// The image configuration, which carries the environment and the entry
    /// point. Not used to build a root filesystem, and not fetched: what
    /// names the image a build is on is the manifest's own digest.
    pub config: Descriptor,
    /// The layers, oldest first. Applying them in this order and no other is
    /// what makes a root filesystem.
    pub layers: Vec<Descriptor>,
}

/// What came back.
#[derive(Debug, Clone)]
pub enum Document {
    /// A list, to pick from.
    Index(Index),
    /// One image, to pull.
    Manifest(Manifest),
}

/// Why a document cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The registry answered with something this does not know how to read.
    #[error(
        "the registry answered with {media_type:?}, which is neither an image index nor an \
         image manifest. atomos reads the OCI and Docker v2 forms of both"
    )]
    UnknownType {
        /// What it said it was.
        media_type: String,
    },

    /// The document does not parse as what it said it was. Where it fails
    /// is said and the parser's own words are not, for those quote what
    /// they read.
    #[error(
        "the registry answered with {media_type:?} that does not parse as one: {why} at line \
         {line}, column {column}"
    )]
    Malformed {
        /// What it said it was.
        media_type: String,
        /// The kind of fault, in words.
        why: &'static str,
        /// The line it is on, from 1.
        line: usize,
        /// The column it is in, from 1.
        column: usize,
    },

    /// The index has nothing for the machine we build for.
    #[error(
        "the image has no {ARCHITECTURE}/{OS} build. It offers: {offered}. \
         atomos builds for {ARCHITECTURE} only"
    )]
    NoSuchPlatform {
        /// What it does offer, for a person deciding whether to look elsewhere.
        offered: String,
    },
}

/// Read what a registry answered with.
///
/// The media type is taken from the response header rather than guessed from
/// the body, because the two documents differ by one field and guessing wrong
/// produces a failure about the wrong thing.
///
/// # Errors
///
/// [`Error`], naming the media type in every case, because that is the thing
/// a reader needs in order to tell what happened.
pub fn read(media_type: &str, body: &[u8]) -> Result<Document, Error> {
    let malformed = |source| malformed(media_type, &source);

    if INDEX_TYPES.contains(&media_type) {
        return serde_json::from_slice(body)
            .map(Document::Index)
            .map_err(malformed);
    }
    if MANIFEST_TYPES.contains(&media_type) {
        return serde_json::from_slice(body)
            .map(Document::Manifest)
            .map_err(malformed);
    }
    Err(Error::UnknownType {
        media_type: media_type.to_owned(),
    })
}

/// Read a document kept by its digest, with no response to say what it is:
/// by the media type it carries, or -- where it carries none, which OCI
/// allows -- by whether it lists manifests, which only an index does.
///
/// # Errors
///
/// As [`read`].
pub fn read_kept(body: &[u8]) -> Result<Document, Error> {
    #[derive(Deserialize)]
    struct Said {
        #[serde(rename = "mediaType", default)]
        media_type: Option<String>,
        #[serde(default)]
        manifests: Option<Vec<serde::de::IgnoredAny>>,
    }
    let said: Said =
        serde_json::from_slice(body).map_err(|source| malformed("a kept document", &source))?;
    let media_type = said.media_type.unwrap_or_else(|| {
        if said.manifests.is_some() {
            INDEX_TYPES[0].to_owned()
        } else {
            MANIFEST_TYPES[0].to_owned()
        }
    });
    read(&media_type, body)
}

/// A document that does not parse, said by where and by what kind of fault:
/// the parser's own words quote what it read, and what a registry answers is
/// no text for a message.
fn malformed(media_type: &str, source: &serde_json::Error) -> Error {
    use serde_json::error::Category;
    Error::Malformed {
        media_type: media_type.to_owned(),
        why: match source.classify() {
            Category::Data => "a value is not what the document holds there",
            Category::Eof => "it ends before it is whole",
            // Reading from memory fails at no input and output.
            Category::Syntax | Category::Io => "it is no JSON",
        },
        line: source.line(),
        column: source.column(),
    }
}

impl Index {
    /// The entry for the machine atomos builds for.
    ///
    /// # Errors
    ///
    /// [`Error::NoSuchPlatform`], listing what the image does offer — the
    /// question a person asks next is whether to look elsewhere, and that
    /// needs the list.
    pub fn for_this_machine(&self) -> Result<&Descriptor, Error> {
        let wanted = |descriptor: &&Descriptor| {
            descriptor
                .platform
                .as_ref()
                .is_some_and(|platform| platform.architecture == ARCHITECTURE && platform.os == OS)
        };
        if let Some(found) = self.manifests.iter().find(wanted) {
            return Ok(found);
        }

        let mut offered: Vec<String> = self
            .manifests
            .iter()
            .filter_map(|descriptor| descriptor.platform.as_ref())
            .map(|platform| crate::escaped(&format!("{}/{}", platform.architecture, platform.os)))
            .collect();
        offered.sort();
        offered.dedup();
        Err(Error::NoSuchPlatform {
            offered: if offered.is_empty() {
                "nothing that says which machine it is for".to_owned()
            } else {
                offered.join(", ")
            },
        })
    }
}
