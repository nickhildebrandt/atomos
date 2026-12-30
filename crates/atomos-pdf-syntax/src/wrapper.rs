// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The unencrypted wrapper document of ISO 32000-2 section 7.6.7: a plain
//! file that carries an encrypted payload document as an embedded file,
//! encrypted by a cryptographic filter the standard does not define, and
//! shows a reader that cannot open the payload a page that says so.
//!
//! The wrapper is a portable collection (section 12.3.5): its catalogue
//! holds a `/Collection`. The payload's file specification is an
//! associated file of the catalogue (`/AF`, section 14.13) whose
//! `/AFRelationship` is `/EncryptedPayload`; it holds the encrypted payload
//! dictionary (`/EP`) -- its `/Type` `/EncryptedPayload` where it has one,
//! its `/Subtype` the cryptographic filter's name, its `/Version` the
//! filter's version, a text string -- and names the payload's embedded
//! file stream in its `/EF`.
//!
//! [`Document::wrapper`](crate::document::Document::wrapper) reports what
//! the file holds and decides nothing: whether a viewer offers the
//! payload, and with which filter it opens it, is the viewer's (roadmap
//! M22.197). Every part is read as a file from anywhere is:
//!
//! - only the catalogue's `/AF` is looked through, each of its entries
//!   spending a work unit of the document's budget, the search stopped and
//!   said ([`Code::BudgetExhausted`]) where the budget ends it; the first
//!   payload that reads ends it;
//! - the filter's name is UTF-8 of at most [`MOST_FILTER_BYTES`], the
//!   filter's version at most [`MOST_VERSION_BYTES`] and the file's name
//!   at most [`MOST_NAME_BYTES`] of text, held of the document's budget;
//! - the payload is an embedded file stream, an object of its own;
//! - a file specification that names itself the payload and breaks any of
//!   these is not reported, and said ([`Code::WrapperPayloadMalformed`]).

use crate::cross_reference::CrossReference;
use crate::diagnostic::{Code, Diagnostic};
use crate::object::keys::{
    AF, AF_RELATIONSHIP, COLLECTION, EF, ENCRYPTED_PAYLOAD, EP, F, SUBTYPE, TYPE, UF, VERSION,
};
use crate::object::{
    Array, Dictionary, MaybeReference, Name, ObjectIdentifier, Stream, String, Text,
};

/// The most bytes of a filter's name: a name's own bound (Annex C).
pub const MOST_FILTER_BYTES: usize = 127;

/// The most bytes of a filter's version, as text.
pub const MOST_VERSION_BYTES: usize = 127;

/// The most bytes of the payload's file name, as text.
pub const MOST_NAME_BYTES: usize = 1024;

/// An unencrypted wrapper document's report: whether it is a portable
/// collection, and its encrypted payload.
#[derive(Debug)]
pub struct Wrapper {
    collection: bool,
    payload: Payload,
}

impl Wrapper {
    /// Whether the catalogue holds a `/Collection`, as section 7.6.7 asks
    /// of a wrapper.
    #[must_use]
    pub fn is_collection(&self) -> bool {
        self.collection
    }

    /// The encrypted payload.
    #[must_use]
    pub fn payload(&self) -> &Payload {
        &self.payload
    }
}

/// The encrypted payload of a wrapper: its file specification, its
/// filter, and the embedded file stream that holds it.
#[derive(Debug)]
pub struct Payload {
    specification: Option<ObjectIdentifier>,
    name: Option<Text>,
    filter: std::string::String,
    version: Option<Text>,
    file: ObjectIdentifier,
}

impl Payload {
    /// The file specification's object, where it is one of its own rather
    /// than written in the catalogue's `/AF`.
    #[must_use]
    pub fn specification(&self) -> Option<ObjectIdentifier> {
        self.specification
    }

    /// The payload's file name: the file specification's `/UF`, or else its
    /// `/F`, read as a text string.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_ref().map(Text::as_str)
    }

    /// The name of the cryptographic filter the payload is encrypted with
    /// (the encrypted payload dictionary's `/Subtype`).
    #[must_use]
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// The filter's version (`/Version`), where the dictionary gives one.
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_ref().map(Text::as_str)
    }

    /// The embedded file stream that holds the encrypted payload document.
    #[must_use]
    pub fn file(&self) -> ObjectIdentifier {
        self.file
    }
}

/// A part of a payload's file specification that does not read.
struct Malformed;

/// The wrapper the document of `cross_reference` is, where its
/// catalogue's `/AF` names an encrypted payload that reads.
pub(crate) fn read(cross_reference: &CrossReference) -> Option<Wrapper> {
    let catalogue = cross_reference.catalogue_dictionary()?;
    let files = catalogue.get::<Array<'_>>(AF)?;
    let context = cross_reference.context();
    for item in files.items() {
        if let Err(stop) = context.budget().spend(1) {
            context.stopped(stop, Some(cross_reference.catalogue()));
            return None;
        }
        let Some((specification, dictionary)) = resolved(cross_reference, item) else {
            continue;
        };
        if dictionary.get::<Name<'_>>(AF_RELATIONSHIP).as_deref() != Some(ENCRYPTED_PAYLOAD) {
            continue;
        }
        let Ok(payload) = payload(cross_reference, &dictionary, specification) else {
            let object = specification.unwrap_or_else(|| cross_reference.catalogue());
            context.record(Diagnostic::new(Code::WrapperPayloadMalformed).of(object));
            continue;
        };
        return Some(Wrapper {
            collection: catalogue.get::<Dictionary<'_>>(COLLECTION).is_some(),
            payload,
        });
    }
    None
}

/// An entry of `/AF`, resolved to a dictionary, with its object where it
/// is one of its own.
fn resolved<'a>(
    cross_reference: &'a CrossReference,
    item: MaybeReference<'a>,
) -> Option<(Option<ObjectIdentifier>, Dictionary<'a>)> {
    match item {
        MaybeReference::Indirect(identifier) => Some((
            Some(identifier),
            cross_reference.get::<Dictionary<'a>>(identifier)?,
        )),
        MaybeReference::Direct(object) => Some((None, object.cast::<Dictionary<'a>>()?)),
    }
}

/// The payload the file specification `dictionary` names.
fn payload(
    cross_reference: &CrossReference,
    dictionary: &Dictionary<'_>,
    specification: Option<ObjectIdentifier>,
) -> Result<Payload, Malformed> {
    let encrypted = dictionary.get::<Dictionary<'_>>(EP).ok_or(Malformed)?;
    let typed = !encrypted.contains_key(TYPE)
        || encrypted.get::<Name<'_>>(TYPE).as_deref() == Some(ENCRYPTED_PAYLOAD);
    let filter = encrypted
        .get::<Name<'_>>(SUBTYPE)
        .filter(|_| typed)
        .and_then(|name| core::str::from_utf8(&name).ok().map(str::to_owned))
        .filter(|name| name.len() <= MOST_FILTER_BYTES)
        .ok_or(Malformed)?;
    let version = text(&encrypted, VERSION, MOST_VERSION_BYTES)?;
    let name = match text(dictionary, UF, MOST_NAME_BYTES)? {
        Some(name) => Some(name),
        None => text(dictionary, F, MOST_NAME_BYTES)?,
    };
    let file = dictionary
        .get::<Dictionary<'_>>(EF)
        .and_then(|files| files.reference(F).or_else(|| files.reference(UF)))
        .filter(|file| cross_reference.get::<Stream<'_>>(*file).is_some())
        .ok_or(Malformed)?;
    Ok(Payload {
        specification,
        name,
        filter,
        version,
        file,
    })
}

/// The text string `key` of `dictionary`, where it has one: refused where
/// it is no string, or its text is longer than `most` bytes or more than
/// the budget holds.
fn text(dictionary: &Dictionary<'_>, key: &[u8], most: usize) -> Result<Option<Text>, Malformed> {
    if !dictionary.contains_key(key) {
        return Ok(None);
    }
    dictionary
        .get::<String<'_>>(key)
        .and_then(|string| string.text().ok())
        .filter(|text| text.as_str().len() <= most)
        .map(Some)
        .ok_or(Malformed)
}
