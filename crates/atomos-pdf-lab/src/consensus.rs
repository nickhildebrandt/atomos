// SPDX-License-Identifier: Apache-2.0

//! The consensus of decision 0254 section 8, defined once: a page is in
//! the consensus set where PDFium and MuPDF both drew it and their
//! drawings agree ([`Class::Agrees`]); a candidate's drawing agrees with
//! the consensus where it agrees with both; and a candidate is worse than
//! Poppler on a page of the set where Poppler's drawing agrees with the
//! consensus and the candidate's does not. Every count of the consensus
//! gate (roadmap M22.194) is a count of these judgements.

use crate::agreement::{Class, Compared, compare};
use crate::raster::Raster;

/// What a reference engine made of a page.
#[derive(Debug, Clone, Copy)]
pub enum Drawn<'a> {
    /// It drew the page.
    Page(&'a Raster),
    /// It drew nothing: it refused the file or the page, crashed, ran out
    /// of memory or out of time.
    Nothing,
}

/// A page of the consensus set: PDFium's and MuPDF's drawings, which
/// agree.
#[derive(Debug, Clone, Copy)]
pub struct Consensus<'a> {
    pdfium: &'a Raster,
    mupdf: &'a Raster,
}

/// A drawing judged against the consensus.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Judgement {
    /// Against PDFium's drawing.
    pub pdfium: Compared,
    /// Against MuPDF's.
    pub mupdf: Compared,
}

impl<'a> Consensus<'a> {
    /// The consensus of `pdfium` and `mupdf` on a page, where both drew
    /// it and their drawings agree; none otherwise.
    #[must_use]
    pub fn of(pdfium: Drawn<'a>, mupdf: Drawn<'a>) -> Option<Self> {
        let (Drawn::Page(pdfium), Drawn::Page(mupdf)) = (pdfium, mupdf) else {
            return None;
        };
        (compare(pdfium, mupdf).class() == Class::Agrees).then_some(Self { pdfium, mupdf })
    }

    /// `candidate` judged against both drawings.
    #[must_use]
    pub fn judge(&self, candidate: &Raster) -> Judgement {
        Judgement {
            pdfium: compare(candidate, self.pdfium),
            mupdf: compare(candidate, self.mupdf),
        }
    }
}

impl Judgement {
    /// Whether the drawing agrees with the consensus: with both drawings.
    #[must_use]
    pub fn agrees(&self) -> bool {
        self.pdfium.class() == Class::Agrees && self.mupdf.class() == Class::Agrees
    }

    /// Whether a candidate judged so is worse than Poppler judged
    /// `poppler` on the same page: Poppler's drawing agrees and the
    /// candidate's does not. A candidate that drew nothing is judged by
    /// [`worse_than_poppler_without_a_drawing`].
    #[must_use]
    pub fn worse_than(&self, poppler: Option<&Judgement>) -> bool {
        poppler.is_some_and(Self::agrees) && !self.agrees()
    }
}

/// Whether a candidate that drew nothing on a page of the consensus set is
/// worse than Poppler there: where Poppler's drawing agrees.
#[must_use]
pub fn worse_than_poppler_without_a_drawing(poppler: Option<&Judgement>) -> bool {
    poppler.is_some_and(Judgement::agrees)
}
