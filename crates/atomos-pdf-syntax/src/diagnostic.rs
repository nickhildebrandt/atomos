// SPDX-License-Identifier: Apache-2.0

//! What the syntax tolerated: a deviation from ISO 32000-2 that it read
//! past, repaired, left out or stopped at, said once with where it was.
//!
//! A refused operation is an [`Error`](crate::Error); everything else a
//! reader of a damaged file does differently from what the file says is a
//! [`Diagnostic`] (CONTRIBUTING section 6a: nothing silent). Each has a stable
//! [`Code`] -- its identifier in the catalogue `docs/pdf/diagnostics.md`
//! -- a [`Class`], the byte offset it concerns and the object, where there
//! is one. Its words name no content of the document beyond an object
//! number and an offset: diagnostics are journalled, and a document's text
//! has no business in a journal.
//!
//! A document collects its diagnostics in one [`Diagnostics`]: the same
//! deviation met twice (an object resolved on two pages) is recorded once,
//! at most [`MOST_DIAGNOSTICS`] are kept, and the number of those not kept
//! is counted, never lost.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use crate::object::ObjectIdentifier;

/// The most distinct diagnostics a document keeps; past it they are
/// counted.
pub const MOST_DIAGNOSTICS: usize = 4096;

/// What kind of deviation a diagnostic records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// The file broke a rule, and the syntax chose one reading of it and
    /// went on: the choice is the diagnostic.
    Repaired,
    /// Something the file holds was left out because it could not be read.
    Ignored,
    /// A limit of the document's budget stopped the work; what was done
    /// before it stands.
    Exhausted,
    /// The file uses something the engine does not read yet.
    Unsupported,
}

impl Class {
    /// The class's word in the catalogue.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Repaired => "repaired",
            Self::Ignored => "ignored",
            Self::Exhausted => "exhausted",
            Self::Unsupported => "unsupported",
        }
    }
}

/// A diagnostic's stable identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Code {
    /// The file has no `%PDF-` header in its first kilobyte.
    HeaderMissing,
    /// `startxref` is missing or points at no cross-reference section.
    StartMissing,
    /// The cross-reference data could not be read and was rebuilt by
    /// scanning the file for objects.
    CrossReferenceRebuilt,
    /// A cross-reference entry's offset does not hold the object it names;
    /// the object was taken from where the scan found it.
    EntryOffsetWrong,
    /// A cross-reference table's entry is not 20 bytes long (19 or 21 are
    /// read, as writers produce them).
    EntryLengthNonstandard,
    /// An object number occurs more than once in the scan; the occurrence
    /// latest in the file was taken, at the diagnostic's offset.
    DuplicateObjectChosen,
    /// The repair chose a trailer among those the scan found: the latest
    /// whose `/Root` has a page tree, else the latest whose `/Root` is
    /// there; at the diagnostic's offset.
    TrailerChosen,
    /// The scan found no trailer naming a catalogue; the latest object of
    /// `/Type /Catalog` was taken as the document's catalogue, at the
    /// diagnostic's offset.
    CatalogueChosen,
    /// A `/Prev` or `/XRefStm` chain reached a section it had read before;
    /// the walk stopped there.
    SectionCycle,
    /// The cross-reference chain is longer than the syntax reads.
    SectionChainTooLong,
    /// A stream's `/Length` does not end at `endstream`; its end was found
    /// by searching for the keyword.
    StreamLengthWrong,
    /// A reference names an object the file does not have; it reads as
    /// `null` (ISO 32000-2 section 7.3.10).
    ReferenceUnresolved,
    /// An object stream names itself, directly or through another; the
    /// member was left out.
    ObjectStreamCycle,
    /// An object stream's header or member could not be read.
    ObjectStreamBroken,
    /// The page tree's `/Kids` revisit a node; the walk stopped there.
    PageTreeCycle,
    /// The page tree could not be read, and the pages were found by
    /// scanning the objects for `/Type /Page`.
    PageTreeRebuilt,
    /// Objects are nested deeper than the syntax reads.
    NestingTooDeep,
    /// A stream names a filter the specification does not define.
    FilterUnknown,
    /// A filter's data broke its format; what was decoded before the break
    /// stands.
    FilterBroken,
    /// A predictor's parameters are out of range; the data was left as the
    /// filter decoded it.
    PredictorBroken,
    /// An image filter's stream was handed on as it is encoded, since the
    /// reader asked for its bytes without a codec.
    ImageLeftEncoded,
    /// A stream's data lives in an external file (`/F`), which is never
    /// read.
    ExternalStream,
    /// The document's budget stopped a decode, a table, a walk or a read.
    BudgetExhausted,
    /// The file ends without `%%EOF` after its last revision.
    EndMarkerMissing,
    /// A font's embedded program could not be read; the font's glyphs are
    /// drawn from a substitute (`atomos-pdf-font`).
    FontProgramBroken,
    /// A font is neither embedded nor one of the standard 14; a face of
    /// the machine's fonts, chosen by its script and style, draws its
    /// glyphs, each fitted to the document's widths.
    FontSubstituted,
    /// A font dictionary's `/Subtype` names no font type, or a composite
    /// font names no CIDFont; its text is not drawn.
    FontTypeUnknown,
    /// A `CMap` -- an encoding or a `ToUnicode` map -- could not be read;
    /// the font goes on without it.
    CMapBroken,
    /// An encoding names a `CMap` that is neither embedded nor one of the
    /// predefined, or a composite font names no encoding; the font's text
    /// is not drawn.
    CMapUnknown,
}

impl Code {
    /// Every code, in the catalogue's order.
    pub const ALL: [Self; 29] = [
        Self::HeaderMissing,
        Self::StartMissing,
        Self::CrossReferenceRebuilt,
        Self::EntryOffsetWrong,
        Self::EntryLengthNonstandard,
        Self::DuplicateObjectChosen,
        Self::TrailerChosen,
        Self::CatalogueChosen,
        Self::SectionCycle,
        Self::SectionChainTooLong,
        Self::StreamLengthWrong,
        Self::ReferenceUnresolved,
        Self::ObjectStreamCycle,
        Self::ObjectStreamBroken,
        Self::PageTreeCycle,
        Self::PageTreeRebuilt,
        Self::NestingTooDeep,
        Self::FilterUnknown,
        Self::FilterBroken,
        Self::PredictorBroken,
        Self::ImageLeftEncoded,
        Self::ExternalStream,
        Self::BudgetExhausted,
        Self::EndMarkerMissing,
        Self::FontProgramBroken,
        Self::FontSubstituted,
        Self::FontTypeUnknown,
        Self::CMapBroken,
        Self::CMapUnknown,
    ];

    /// The stable identifier, as the catalogue and the journal write it.
    #[must_use]
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::HeaderMissing => "pdf-header-missing",
            Self::StartMissing => "pdf-start-missing",
            Self::CrossReferenceRebuilt => "pdf-cross-reference-rebuilt",
            Self::EntryOffsetWrong => "pdf-entry-offset-wrong",
            Self::EntryLengthNonstandard => "pdf-entry-length-nonstandard",
            Self::DuplicateObjectChosen => "pdf-duplicate-object-chosen",
            Self::TrailerChosen => "pdf-trailer-chosen",
            Self::CatalogueChosen => "pdf-catalogue-chosen",
            Self::SectionCycle => "pdf-section-cycle",
            Self::SectionChainTooLong => "pdf-section-chain-too-long",
            Self::StreamLengthWrong => "pdf-stream-length-wrong",
            Self::ReferenceUnresolved => "pdf-reference-unresolved",
            Self::ObjectStreamCycle => "pdf-object-stream-cycle",
            Self::ObjectStreamBroken => "pdf-object-stream-broken",
            Self::PageTreeCycle => "pdf-page-tree-cycle",
            Self::PageTreeRebuilt => "pdf-page-tree-rebuilt",
            Self::NestingTooDeep => "pdf-nesting-too-deep",
            Self::FilterUnknown => "pdf-filter-unknown",
            Self::FilterBroken => "pdf-filter-broken",
            Self::PredictorBroken => "pdf-predictor-broken",
            Self::ImageLeftEncoded => "pdf-image-left-encoded",
            Self::ExternalStream => "pdf-external-stream",
            Self::BudgetExhausted => "pdf-budget-exhausted",
            Self::EndMarkerMissing => "pdf-end-marker-missing",
            Self::FontProgramBroken => "pdf-font-program-broken",
            Self::FontSubstituted => "pdf-font-substituted",
            Self::FontTypeUnknown => "pdf-font-type-unknown",
            Self::CMapBroken => "pdf-cmap-broken",
            Self::CMapUnknown => "pdf-cmap-unknown",
        }
    }

    /// The code's class.
    #[must_use]
    pub const fn class(self) -> Class {
        match self {
            Self::HeaderMissing
            | Self::StartMissing
            | Self::CrossReferenceRebuilt
            | Self::EntryOffsetWrong
            | Self::EntryLengthNonstandard
            | Self::DuplicateObjectChosen
            | Self::TrailerChosen
            | Self::CatalogueChosen
            | Self::StreamLengthWrong
            | Self::PageTreeRebuilt
            | Self::EndMarkerMissing
            | Self::FontProgramBroken
            | Self::FontSubstituted => Class::Repaired,
            Self::SectionCycle
            | Self::ReferenceUnresolved
            | Self::ObjectStreamCycle
            | Self::ObjectStreamBroken
            | Self::PageTreeCycle
            | Self::FilterBroken
            | Self::PredictorBroken
            | Self::FontTypeUnknown
            | Self::CMapBroken
            | Self::CMapUnknown => Class::Ignored,
            Self::SectionChainTooLong | Self::NestingTooDeep | Self::BudgetExhausted => {
                Class::Exhausted
            }
            Self::FilterUnknown | Self::ImageLeftEncoded | Self::ExternalStream => {
                Class::Unsupported
            }
        }
    }

    /// What the code says, in words that name nothing of the document.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::HeaderMissing => "the file has no %PDF- header in its first kilobyte",
            Self::StartMissing => "startxref is missing or points at no cross-reference section",
            Self::CrossReferenceRebuilt => {
                "the cross-reference data could not be read and was rebuilt by scanning the file"
            }
            Self::EntryOffsetWrong => {
                "a cross-reference entry's offset does not hold its object; the scan's was taken"
            }
            Self::EntryLengthNonstandard => "a cross-reference entry is not 20 bytes long",
            Self::DuplicateObjectChosen => {
                "an object occurs more than once; the occurrence latest in the file was taken"
            }
            Self::TrailerChosen => {
                "the repair chose the latest trailer whose catalogue is there, a page tree's first"
            }
            Self::CatalogueChosen => {
                "no trailer names a catalogue; the latest catalogue object in the file was taken"
            }
            Self::SectionCycle => "the cross-reference chain revisits a section; the walk stopped",
            Self::SectionChainTooLong => "the cross-reference chain is longer than is read",
            Self::StreamLengthWrong => {
                "a stream's /Length does not end at endstream; the keyword was searched for"
            }
            Self::ReferenceUnresolved => "a reference names an object the file does not have",
            Self::ObjectStreamCycle => "an object stream names itself; the member was left out",
            Self::ObjectStreamBroken => "an object stream's header or member could not be read",
            Self::PageTreeCycle => "the page tree revisits a node; the walk stopped there",
            Self::PageTreeRebuilt => "the page tree could not be read; pages were found by a scan",
            Self::NestingTooDeep => "objects are nested deeper than is read",
            Self::FilterUnknown => "a stream names a filter the specification does not define",
            Self::FilterBroken => "a filter's data broke its format; what came before stands",
            Self::PredictorBroken => {
                "a predictor's parameters are out of range; it was not applied"
            }
            Self::ImageLeftEncoded => {
                "an image stream was handed on encoded, as no codec was given"
            }
            Self::ExternalStream => "a stream's data lives in an external file, which is not read",
            Self::BudgetExhausted => {
                "the document's budget stopped a decode, a table, a walk or a read"
            }
            Self::EndMarkerMissing => "the file ends without %%EOF after its last revision",
            Self::FontProgramBroken => {
                "a font's embedded program could not be read; a substitute draws its glyphs"
            }
            Self::FontSubstituted => {
                "a font is not embedded; a face of the machine's fonts draws its glyphs"
            }
            Self::FontTypeUnknown => {
                "a font dictionary names no font type, or a composite font no CIDFont; its text is not drawn"
            }
            Self::CMapBroken => "a CMap could not be read; the font goes on without it",
            Self::CMapUnknown => {
                "an encoding names a CMap that is neither embedded nor predefined, or a composite font none"
            }
        }
    }
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.identifier())
    }
}

/// One tolerated deviation, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Diagnostic {
    /// What.
    pub code: Code,
    /// The byte of the file it concerns, where there is one.
    pub offset: Option<u64>,
    /// The object it concerns, where there is one.
    pub object: Option<ObjectIdentifier>,
}

impl Diagnostic {
    /// `code`, with neither offset nor object.
    #[must_use]
    pub const fn new(code: Code) -> Self {
        Self {
            code,
            offset: None,
            object: None,
        }
    }

    /// The same, at byte `offset`.
    #[must_use]
    pub const fn at(self, offset: u64) -> Self {
        Self {
            offset: Some(offset),
            ..self
        }
    }

    /// The same, concerning `object`.
    #[must_use]
    pub const fn of(self, object: ObjectIdentifier) -> Self {
        Self {
            object: Some(object),
            ..self
        }
    }
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.code,
            self.code.class().word(),
            self.code.words()
        )?;
        if let Some(object) = self.object {
            write!(f, ", object {} {}", object.number, object.generation)?;
        }
        if let Some(offset) = self.offset {
            write!(f, ", at byte {offset}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Recorded {
    kept: BTreeSet<Diagnostic>,
    not_kept: u64,
}

/// A document's diagnostics, each recorded once.
#[derive(Debug, Default)]
pub struct Diagnostics {
    recorded: Mutex<Recorded>,
}

impl Diagnostics {
    /// No diagnostics yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `diagnostic`, unless it is recorded already; past
    /// [`MOST_DIAGNOSTICS`] it is counted instead.
    pub fn record(&self, diagnostic: Diagnostic) {
        let mut recorded = self.recorded.lock().unwrap_or_else(PoisonError::into_inner);
        if recorded.kept.contains(&diagnostic) {
            return;
        }
        if recorded.kept.len() < MOST_DIAGNOSTICS {
            recorded.kept.insert(diagnostic);
        } else {
            recorded.not_kept = recorded.not_kept.saturating_add(1);
        }
    }

    /// The diagnostics kept, in their order (by code, then offset, then
    /// object): the same file gives the same list.
    #[must_use]
    pub fn kept(&self) -> Vec<Diagnostic> {
        let recorded = self.recorded.lock().unwrap_or_else(PoisonError::into_inner);
        recorded.kept.iter().copied().collect()
    }

    /// How many diagnostics were met past [`MOST_DIAGNOSTICS`], repeats
    /// included: past the bound they are counted, not compared.
    #[must_use]
    pub fn not_kept(&self) -> u64 {
        self.recorded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .not_kept
    }

    /// Whether any diagnostic of `code` was recorded.
    #[must_use]
    pub fn contains(&self, code: Code) -> bool {
        self.recorded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .kept
            .iter()
            .any(|diagnostic| diagnostic.code == code)
    }
}
