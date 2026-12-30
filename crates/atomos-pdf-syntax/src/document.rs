// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `pdf` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the context, the page index, the opening of an encrypted document and
// the wrapper's report are atomos's own.

//! A document: its cross-reference data, its pages and its version.

use atomos_cryptography::pdf::FileKey;

use crate::context::Context;
use crate::cross_reference::{CrossReference, Revision};
use crate::data::Bytes;
use crate::diagnostic::{Code, Diagnostic};
use crate::encryption::{Handler, Permissions, Unlock};
use crate::error::Error;
use crate::object::Name;
use crate::object::keys::VERSION;
use crate::page::{Page, PageIndex};
use crate::reader::Reader;
use crate::wrapper::{self, Wrapper};

/// A version of PDF a file declares (section 7.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    /// PDF 1.0.
    Pdf10,
    /// PDF 1.1.
    Pdf11,
    /// PDF 1.2.
    Pdf12,
    /// PDF 1.3.
    Pdf13,
    /// PDF 1.4.
    Pdf14,
    /// PDF 1.5.
    Pdf15,
    /// PDF 1.6.
    Pdf16,
    /// PDF 1.7.
    Pdf17,
    /// PDF 2.0.
    Pdf20,
}

impl Version {
    /// The version `bytes` start with, as `1.7` or `2.0`.
    ///
    /// # Errors
    ///
    /// [`UnknownVersion`] where they start with no version PDF defines.
    pub fn read(bytes: &[u8]) -> Result<Self, UnknownVersion> {
        Ok(match bytes.get(..VERSION_LENGTH).ok_or(UnknownVersion)? {
            b"1.0" => Self::Pdf10,
            b"1.1" => Self::Pdf11,
            b"1.2" => Self::Pdf12,
            b"1.3" => Self::Pdf13,
            b"1.4" => Self::Pdf14,
            b"1.5" => Self::Pdf15,
            b"1.6" => Self::Pdf16,
            b"1.7" => Self::Pdf17,
            b"2.0" => Self::Pdf20,
            _ => return Err(UnknownVersion),
        })
    }
}

/// Why bytes name no version: they start with none of 1.0 to 1.7 and 2.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the bytes start with no version of PDF: 1.0 to 1.7, or 2.0")]
pub struct UnknownVersion;

/// The bytes of a version, as `1.7`.
const VERSION_LENGTH: usize = 3;

/// How far into a file its `%PDF-` header is looked for (Annex I's
/// tolerance of bytes before the header, as other readers have it).
const HEADER_WINDOW: usize = 1024;

/// A document, opened.
#[derive(Debug)]
pub struct Document {
    cross_reference: CrossReference,
    pages: PageIndex,
    version: Version,
}

impl Document {
    /// Reads the document `data` holds, with `context`; an encrypted one
    /// with the empty password, which opens every document encrypted
    /// without a user's password.
    ///
    /// # Errors
    ///
    /// As [`Self::read_unlocked`]'s.
    pub fn read(data: impl Into<Bytes>, context: Context) -> Result<Self, Error> {
        Self::read_unlocked(data, context, Unlock::Empty)
    }

    /// Reads the document `data` holds, with `context`; an encrypted one
    /// opened with `unlock`: a person's password, or a recipient's seed.
    ///
    /// # Errors
    ///
    /// [`Error::NoCatalogue`] when not even a scan finds a catalogue,
    /// [`Error::Locked`] for an encrypted document `unlock` does not open,
    /// [`Error::Encrypted`] for one encrypted in a form atomos does not
    /// read, and [`Error::Stopped`] when the budget or the request stopped
    /// the work.
    pub fn read_unlocked(
        data: impl Into<Bytes>,
        context: Context,
        unlock: Unlock<'_>,
    ) -> Result<Self, Error> {
        let data = data.into();
        let header = match read_header(data.as_ref()) {
            Header::Declared(version) => version,
            Header::Unknown(offset) => {
                context.record(Diagnostic::new(Code::VersionUnknown).at(offset));
                Version::Pdf10
            }
            Header::Missing => {
                context.record(Diagnostic::new(Code::HeaderMissing));
                Version::Pdf10
            }
        };
        let mut cross_reference = CrossReference::new(data, context, unlock)?;
        let version =
            catalogue_version(&cross_reference).map_or(header, |catalogue| catalogue.max(header));
        let pages = PageIndex::new(&cross_reference);
        // What opening read is let go of: the reader's first request
        // starts with the store to evict from, not with streams pinned.
        cross_reference.release();
        Ok(Self {
            cross_reference,
            pages,
            version,
        })
    }

    /// The version: the catalogue's `/Version` where it names a later one
    /// than the header (section 7.2.2), else the header's, else 1.0; each
    /// that names no version said ([`Code::VersionUnknown`]) when the
    /// document was opened.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The security handler an encrypted document was opened with, and
    /// what it grants the person who opened it; none for a plain document.
    #[must_use]
    pub fn encryption(&self) -> Option<(Handler, Permissions)> {
        self.cross_reference
            .security()
            .map(|security| (security.handler(), security.permissions()))
    }

    /// The file key an encrypted document was opened with: the key an
    /// incremental save of a revision 6 or 7 document (AES-256) encrypts
    /// its new strings and streams under while its protection stays as it
    /// is. A changed password never reuses it
    /// ([`encryption::protect`](crate::encryption::protect) draws a new
    /// one). Its bytes never leave `atomos-cryptography`; an older
    /// handler's key encrypts nothing there. None for a plain document and
    /// for one that opened without a key.
    #[must_use]
    pub fn file_key(&self) -> Option<&FileKey> {
        self.cross_reference.security()?.key()
    }

    /// What the document carries as an unencrypted wrapper (section
    /// 7.6.7): whether it is a portable collection, and the encrypted
    /// payload its catalogue's `/AF` names, its filter and its embedded
    /// file; none where it names no payload that reads (see
    /// [`wrapper`]). Read anew at each call.
    #[must_use]
    pub fn wrapper(&self) -> Option<Wrapper> {
        wrapper::read(&self.cross_reference)
    }

    /// The cross-reference data, through which every object is read.
    #[must_use]
    pub fn cross_reference(&self) -> &CrossReference {
        &self.cross_reference
    }

    /// The context the document is read with: its budget, its limits and
    /// its diagnostics.
    #[must_use]
    pub fn context(&self) -> &Context {
        self.cross_reference.context()
    }

    /// The revisions of the file, oldest first.
    #[must_use]
    pub fn revisions(&self) -> &[Revision] {
        self.cross_reference.revisions()
    }

    /// How many pages.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// The page at `number`, from 0.
    #[must_use]
    pub fn page(&self, number: usize) -> Option<Page<'_>> {
        self.pages.page(&self.cross_reference, number)
    }

    /// Lets go of what the objects read so far borrow, between requests:
    /// see [`CrossReference::release`].
    pub fn release(&mut self) {
        self.cross_reference.release();
    }
}

/// What the file's first kilobyte says of its version.
enum Header {
    /// No `%PDF-` header.
    Missing,
    /// A header whose version, at this offset, is none PDF defines.
    Unknown(u64),
    /// A header naming this version.
    Declared(Version),
}

/// The `%PDF-` header that starts in the file's first kilobyte, its
/// version read from the file, even where it runs past the kilobyte.
fn read_header(data: &[u8]) -> Header {
    let mut reader = Reader::new(data.get(..HEADER_WINDOW).unwrap_or(data));
    while reader.forward_tag(b"%PDF-").is_none() {
        if reader.read_byte().is_none() {
            return Header::Missing;
        }
    }
    let at = reader.offset();
    match Version::read(data.get(at..).unwrap_or_default()) {
        Ok(version) => Header::Declared(version),
        Err(UnknownVersion) => Header::Unknown(at as u64),
    }
}

/// The version the catalogue's `/Version` names, where it has one: a name
/// that is a version whole, as `/1.7` (a header's version is followed by
/// its line's end, a name by nothing); one that names no version is said,
/// of the catalogue, and left out.
fn catalogue_version(cross_reference: &CrossReference) -> Option<Version> {
    let root = cross_reference.catalogue_dictionary()?;
    if !root.contains_key(VERSION) {
        return None;
    }
    let version = root
        .get::<Name<'_>>(VERSION)
        .filter(|name| name.len() == VERSION_LENGTH)
        .and_then(|name| Version::read(&name).ok());
    if version.is_none() {
        cross_reference
            .context()
            .record(Diagnostic::new(Code::VersionUnknown).of(cross_reference.catalogue()));
    }
    version
}
