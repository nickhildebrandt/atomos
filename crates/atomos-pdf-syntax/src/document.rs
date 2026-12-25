// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `pdf` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the context, the page index and the refusal of encryption are atomos's
// own.

//! A document: its cross-reference data, its pages and its version.

use std::sync::OnceLock;

use crate::context::Context;
use crate::data::Bytes;
use crate::diagnostic::{Code, Diagnostic};
use crate::error::Error;
use crate::object::Name;
use crate::object::keys::VERSION;
use crate::page::{Page, PageIndex};
use crate::reader::Reader;
use crate::xref::{Revision, XRef};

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
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        Some(match bytes.get(..3)? {
            b"1.0" => Self::Pdf10,
            b"1.1" => Self::Pdf11,
            b"1.2" => Self::Pdf12,
            b"1.3" => Self::Pdf13,
            b"1.4" => Self::Pdf14,
            b"1.5" => Self::Pdf15,
            b"1.6" => Self::Pdf16,
            b"1.7" => Self::Pdf17,
            b"2.0" => Self::Pdf20,
            _ => return None,
        })
    }
}

/// How far into a file its `%PDF-` header is looked for (Annex I's
/// tolerance of bytes before the header, as other readers have it).
const HEADER_WINDOW: usize = 1024;

/// A document, opened.
#[derive(Debug)]
pub struct Document {
    xref: XRef,
    pages: PageIndex,
    /// The index walked again once a repair replaced the table `pages`
    /// was walked in.
    repaired_pages: OnceLock<PageIndex>,
    header: Option<Version>,
}

impl Document {
    /// Reads the document `data` holds, with `context`.
    ///
    /// # Errors
    ///
    /// [`Error::NoCatalogue`] when not even a scan finds a catalogue,
    /// [`Error::Encrypted`] for an encrypted document, and
    /// [`Error::Stopped`] when the budget or the request stopped the work.
    pub fn read(data: impl Into<Bytes>, context: Context) -> Result<Self, Error> {
        let data = data.into();
        let header = read_header(data.as_ref());
        if header.is_none() {
            context.record(Diagnostic::new(Code::HeaderMissing));
        }
        let mut xref = XRef::new(data, context)?;
        let pages = PageIndex::new(&xref);
        // What opening read is let go of: the reader's first request
        // starts with the store to evict from, not with streams pinned.
        xref.release();
        Ok(Self {
            xref,
            pages,
            repaired_pages: OnceLock::new(),
            header,
        })
    }

    /// The version: the catalogue's `/Version` where it names a later one
    /// than the header (section 7.2.2), else the header's, else 1.0.
    #[must_use]
    pub fn version(&self) -> Version {
        let catalogue = self
            .xref
            .root_dict()
            .and_then(|root| root.get::<Name<'_>>(VERSION))
            .and_then(|name| Version::read(&name));
        let header = self.header.unwrap_or(Version::Pdf10);
        catalogue.map_or(header, |catalogue| catalogue.max(header))
    }

    /// The cross-reference data, through which every object is read.
    #[must_use]
    pub fn xref(&self) -> &XRef {
        &self.xref
    }

    /// The context the document is read with: its budget, its limits and
    /// its diagnostics.
    #[must_use]
    pub fn context(&self) -> &Context {
        self.xref.context()
    }

    /// The revisions of the file, oldest first.
    #[must_use]
    pub fn revisions(&self) -> &[Revision] {
        self.xref.revisions()
    }

    /// How many pages.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.index().len()
    }

    /// The page at `number`, from 0.
    #[must_use]
    pub fn page(&self, number: usize) -> Option<Page<'_>> {
        self.index().page(&self.xref, number)
    }

    /// Lets go of what the objects read so far borrow, between requests:
    /// see [`XRef::release`].
    pub fn release(&mut self) {
        self.xref.release();
    }

    /// The page index walked in the table in force.
    fn index(&self) -> &PageIndex {
        if self.pages.is_current(&self.xref) {
            return &self.pages;
        }
        self.repaired_pages
            .get_or_init(|| PageIndex::new(&self.xref))
    }
}

/// The version of the `%PDF-` header in the file's first kilobyte.
fn read_header(data: &[u8]) -> Option<Version> {
    let window = data.get(..data.len().min(HEADER_WINDOW))?;
    let mut reader = Reader::new(window);
    while reader.forward_tag(b"%PDF-").is_none() {
        reader.read_byte()?;
    }
    Version::read(reader.tail()?)
}
