// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What the syntax tolerated: a deviation from ISO 32000-2 that it read
//! past, repaired, left out or stopped at, said once with where it was.
//!
//! A refused operation is an [`Error`](crate::Error); everything else a
//! reader of a damaged file does differently from what the file says is a
//! [`Diagnostic`] (CONTRIBUTING section 6a: nothing silent). Each has a stable
//! [`Code`] -- its identifier in the catalogue `docs/pdf/diagnostics.md`
//! -- a [`Class`], the byte offset it concerns, the object and the glyph of
//! a font program, where there is one, and the cause beneath it, where its
//! code has more than one. Its words name no content of the document beyond
//! an object number, a glyph number and an offset: diagnostics are
//! journalled, and a document's text has no business in a journal.
//!
//! A document collects its diagnostics in one [`Diagnostics`]: the same
//! deviation met twice (an object resolved on two pages) is recorded once,
//! at most [`MOST_DIAGNOSTICS`] are kept -- the first in the catalogue's
//! order, whatever the order they were met in, so that threads reading one
//! document keep what one thread keeps -- and the recordings of those not
//! kept are counted, never lost.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::object::ObjectIdentifier;

/// The most distinct diagnostics a document keeps: the first in their
/// order; past it the others are counted.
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
    /// The header or the catalogue's `/Version` names no version of PDF
    /// (section 7.2.2): the header's version was taken for the catalogue's,
    /// and 1.0 for the header's; at the header's version or of the
    /// catalogue.
    VersionUnknown,
    /// `startxref` is missing, or it, a `/Prev` or an `/XRefStm` points at
    /// no cross-reference section, at the diagnostic's offset where one
    /// was named.
    SectionMissing,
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
    /// at the diagnostic's offset was taken: the latest in the file, or the
    /// catalogue the repair chose.
    DuplicateObjectChosen,
    /// The repair chose a trailer among those the scan found: the latest
    /// whose `/Root` has a page tree, else the latest whose `/Root` is
    /// there; at the diagnostic's offset.
    TrailerChosen,
    /// The scan found no trailer naming a catalogue; the latest object of
    /// `/Type /Catalog` in the file was taken as the document's catalogue,
    /// the occurrence at the diagnostic's offset, which its number then
    /// names.
    CatalogueChosen,
    /// A `/Prev` or `/XRefStm` chain reached a section it had read before;
    /// the walk stopped there.
    SectionCycle,
    /// The cross-reference chain is longer than the syntax reads.
    SectionChainTooLong,
    /// A cross-reference section's rows end before its `/Size`, its
    /// `/Index` or a table's subsection header says; the section was not
    /// read, at the diagnostic's offset.
    SectionShort,
    /// A cross-reference section at the diagnostic's offset -- one a
    /// `/Prev` or an `/XRefStm` names, or the one `startxref` names -- breaks
    /// its form; it was not read.
    SectionBroken,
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
    /// A token in a dictionary or an array is no object: where a key is
    /// expected it was skipped, and as a value it was read as `null`.
    ValueUnreadable,
    /// A real stands where an integer is required; it was read as the
    /// integer toward zero, within the integer's range.
    IntegerFromReal,
    /// A text string holds bytes its encoding does not define (ISO 32000-2
    /// section 7.9.2.2): a code `PDFDocEncoding` leaves undefined, broken
    /// UTF-16 or UTF-8, or a language escape no second one closes; each
    /// was read as U+FFFD.
    TextStringUndecodable,
    /// A text string opens with `FF FE`, which section 7.9.2.2 does not
    /// define; it was read as UTF-16LE, as PDFBox, pdf.js and qpdf read
    /// it.
    TextStringLittleEndian,
    /// A stream names a filter the specification does not define.
    FilterUnknown,
    /// A filter's data broke its format; what was decoded before the break
    /// stands.
    FilterBroken,
    /// A predictor's parameters are out of range; the data was left as the
    /// filter decoded it.
    PredictorBroken,
    /// The data end inside a predictor's row; the part of the row there
    /// was undone as far as it goes.
    PredictorRowShort,
    /// A row of PNG prediction names a filter type of none of 0 to 4; the
    /// row was left as it is stored.
    PredictorRowTypeUnknown,
    /// An image filter's stream was handed on as it is encoded, since the
    /// reader asked for its bytes without a codec.
    ImageLeftEncoded,
    /// An image's data end, or break its format, part of the way; it was
    /// decoded as far as they go -- the rows before the end stand where its
    /// codec decodes row by row -- and the rest filled as the image's
    /// format fills a missing row, or with samples of nought where no codec
    /// decoded it.
    ImageIncomplete,
    /// An image's data end before any of its rows; the image was refused,
    /// no row of it decoded.
    ImageTruncated,
    /// An image's data break its format before any of its rows; the image
    /// was refused, no row of it decoded.
    ImageMalformed,
    /// An image's data use a part of their format the codec does not
    /// decode; the image was refused, no row of it decoded.
    ImageUnsupported,
    /// An image's data state a size or a count past its codec's bound; the
    /// image was refused, no row of it decoded.
    ImageTooLarge,
    /// A stream's data lives in an external file (`/F`), which is never
    /// read.
    ExternalStream,
    /// A stream's `/F` is neither a string nor a dictionary, so it names no
    /// file (section 7.3.8.2, Table 5): it was left out, and the stream's
    /// own data read.
    StreamFileIgnored,
    /// The document's budget stopped a decode, a table, a walk or a read.
    BudgetExhausted,
    /// The document's budget refused a decoder's own memory -- Brotli's
    /// window, the LZW table -- before the data was decoded further; what
    /// was decoded before stands.
    DecoderMemoryRefused,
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
    /// A TrueType program's `loca` table does not give a glyph the bytes
    /// its data holds -- its offsets out of order, or a pair cutting the
    /// glyph short --; the glyph was read by the length its own `glyf`
    /// data gives (ISO/IEC 14496-22 section 5.3.3).
    FontGlyphRelocated,
    /// A TrueType program's `head` gives an `indexToLocFormat` other than
    /// 0 or 1, which the specification defines; its `loca` table was read as
    /// of long offsets or of short by its length (ISO/IEC 14496-22 section
    /// 5.3.2), as pdf.js reads it.
    FontLocaFormatUndefined,
    /// A font program's `post` table has a version the specification does
    /// not define; the program was read as of version 3.0, without glyph
    /// names (ISO/IEC 14496-22 section 5.2.10).
    FontPostVersionUndefined,
    /// A glyph breaks the rules of its table -- contour ends that do not
    /// increase, flags or coordinates past its data, a component past the
    /// program's glyphs --; it is drawn as nothing.
    FontGlyphInvalid,
    /// A glyph's outline broke off where it was read or drawn -- `skrifa`
    /// could not prepare it, or stopped it mid-way --; what it drew before
    /// stands.
    FontGlyphBroken,
    /// A face of the machine's fonts chosen for a substitute could not be
    /// read; a standard face draws the font.
    FontFaceUnreadable,
    /// A code of a font drawn from a substitute stands for no one
    /// character the face draws; its glyph is drawn as nothing.
    FontCodeUnmapped,
    /// A content stream names an operator ISO 32000-2 Annex A does not define,
    /// outside a compatibility section (section 7.8.2); it and its operands
    /// were skipped (`atomos-pdf-interpret`).
    OperatorUnknown,
    /// An operator's operands are missing or of another kind than the operator
    /// takes; it was skipped, or the stream ended there where it builds a
    /// path, so that no other shape is drawn.
    OperandsUnreadable,
    /// An operator names a resource -- a font, an external object, a graphics
    /// state, a pattern, a shading -- its resources do not hold; it was
    /// skipped.
    ResourceMissing,
    /// A colour space could not be read; what is drawn in it is drawn in
    /// `DeviceGray` (section 8.6.8: the space stays as it was is no choice a
    /// colour of the new space could follow).
    ColourSpaceUnreadable,
    /// A form is drawn inside more forms than are read (`FORM_DEPTH`, 40); it
    /// was left out.
    FormTooDeep,
    /// A form, a pattern or a Type 3 glyph draws itself, directly or through
    /// others; the drawing of itself was left out.
    ContentSelfInvoking,
    /// A content stream breaks off at a token that is neither operand nor
    /// operator, or an inline image without its end; what follows was not
    /// drawn.
    ContentBroken,
    /// Clips and transparency groups nest deeper than the display list draws
    /// (64); what lies inside the deeper ones was left out.
    DrawingTooDeep,
    /// The document's budget stopped a page's interpretation; what was drawn
    /// before stands, and nothing after it.
    InterpretationExhausted,
    /// An image could not be decoded at all -- its codec refused it, its
    /// colour space or its size could not be read; it was not drawn.
    ImageRefused,
    /// A shading -- of `sh` or of a shading pattern -- cannot be read as its
    /// type says: its dictionary, its function or its data; it was not
    /// drawn.
    ShadingUnreadable,
    /// A pattern cannot be read, or its cells would be more than are
    /// drawn; what it paints was left out.
    PatternUnreadable,
    /// A trailer's `/Encrypt` resolves to null -- the null object, or a
    /// reference to no object (section 7.3.10) -- and no trailer names an
    /// encryption dictionary: the document is read as not encrypted.
    EncryptionNull,
    /// An encrypted document holds plain content by its own crypt filters:
    /// a stream plain by its own `/Crypt` filter of `/Identity`, or read
    /// as a cross-reference stream through an object's reference, while
    /// the document encrypts its streams; or crypt filters that encrypt
    /// its strings and not its streams, or the other way round. Content
    /// mixed encrypted and plain, which an attacker who cannot read the
    /// document can add (PDFex); it is read as it is.
    EncryptionMixed,
    /// A string or a stream of an encrypted document does not decrypt
    /// under its key -- its padding or its tag is wrong, its crypt filter
    /// unknown, or the document opened without the key its embedded files
    /// need -- and is left out.
    DecryptionFailed,
    /// The password matched in the form it was typed, not in the form its
    /// revision defines (`PDFDocEncoding`, or SASLprep's): the document's
    /// writer skipped that step.
    PasswordUnprepared,
    /// A file specification of the catalogue's `/AF` names itself an
    /// unencrypted wrapper's encrypted payload (`/AFRelationship
    /// /EncryptedPayload`, section 7.6.7) and lacks its encrypted payload
    /// dictionary, its filter's name or its embedded file stream, or holds
    /// one of them broken or past its bound: it is not reported as the
    /// payload.
    WrapperPayloadMalformed,
}

impl Code {
    /// Every code, in the catalogue's order.
    pub const ALL: [Self; 69] = [
        Self::HeaderMissing,
        Self::VersionUnknown,
        Self::SectionMissing,
        Self::CrossReferenceRebuilt,
        Self::EntryOffsetWrong,
        Self::EntryLengthNonstandard,
        Self::DuplicateObjectChosen,
        Self::TrailerChosen,
        Self::CatalogueChosen,
        Self::SectionCycle,
        Self::SectionChainTooLong,
        Self::SectionShort,
        Self::SectionBroken,
        Self::StreamLengthWrong,
        Self::ReferenceUnresolved,
        Self::ObjectStreamCycle,
        Self::ObjectStreamBroken,
        Self::PageTreeCycle,
        Self::PageTreeRebuilt,
        Self::NestingTooDeep,
        Self::ValueUnreadable,
        Self::IntegerFromReal,
        Self::TextStringUndecodable,
        Self::TextStringLittleEndian,
        Self::FilterUnknown,
        Self::FilterBroken,
        Self::PredictorBroken,
        Self::PredictorRowShort,
        Self::PredictorRowTypeUnknown,
        Self::ImageLeftEncoded,
        Self::ImageIncomplete,
        Self::ImageTruncated,
        Self::ImageMalformed,
        Self::ImageUnsupported,
        Self::ImageTooLarge,
        Self::ExternalStream,
        Self::StreamFileIgnored,
        Self::BudgetExhausted,
        Self::DecoderMemoryRefused,
        Self::EndMarkerMissing,
        Self::FontProgramBroken,
        Self::FontSubstituted,
        Self::FontTypeUnknown,
        Self::CMapBroken,
        Self::CMapUnknown,
        Self::FontGlyphRelocated,
        Self::FontLocaFormatUndefined,
        Self::FontPostVersionUndefined,
        Self::FontGlyphInvalid,
        Self::FontGlyphBroken,
        Self::FontFaceUnreadable,
        Self::FontCodeUnmapped,
        Self::OperatorUnknown,
        Self::OperandsUnreadable,
        Self::ResourceMissing,
        Self::ColourSpaceUnreadable,
        Self::FormTooDeep,
        Self::ContentSelfInvoking,
        Self::ContentBroken,
        Self::DrawingTooDeep,
        Self::InterpretationExhausted,
        Self::ImageRefused,
        Self::ShadingUnreadable,
        Self::PatternUnreadable,
        Self::EncryptionNull,
        Self::EncryptionMixed,
        Self::DecryptionFailed,
        Self::PasswordUnprepared,
        Self::WrapperPayloadMalformed,
    ];

    /// The stable identifier, as the catalogue and the journal write it.
    #[must_use]
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::HeaderMissing => "pdf-header-missing",
            Self::VersionUnknown => "pdf-version-unknown",
            Self::SectionMissing => "pdf-section-missing",
            Self::CrossReferenceRebuilt => "pdf-cross-reference-rebuilt",
            Self::EntryOffsetWrong => "pdf-entry-offset-wrong",
            Self::EntryLengthNonstandard => "pdf-entry-length-nonstandard",
            Self::DuplicateObjectChosen => "pdf-duplicate-object-chosen",
            Self::TrailerChosen => "pdf-trailer-chosen",
            Self::CatalogueChosen => "pdf-catalogue-chosen",
            Self::SectionCycle => "pdf-section-cycle",
            Self::SectionChainTooLong => "pdf-section-chain-too-long",
            Self::SectionShort => "pdf-section-short",
            Self::SectionBroken => "pdf-section-broken",
            Self::StreamLengthWrong => "pdf-stream-length-wrong",
            Self::ReferenceUnresolved => "pdf-reference-unresolved",
            Self::ObjectStreamCycle => "pdf-object-stream-cycle",
            Self::ObjectStreamBroken => "pdf-object-stream-broken",
            Self::PageTreeCycle => "pdf-page-tree-cycle",
            Self::PageTreeRebuilt => "pdf-page-tree-rebuilt",
            Self::NestingTooDeep => "pdf-nesting-too-deep",
            Self::ValueUnreadable => "pdf-value-unreadable",
            Self::IntegerFromReal => "pdf-integer-from-real",
            Self::TextStringUndecodable => "pdf-text-string-undecodable",
            Self::TextStringLittleEndian => "pdf-text-string-little-endian",
            Self::FilterUnknown => "pdf-filter-unknown",
            Self::FilterBroken => "pdf-filter-broken",
            Self::PredictorBroken => "pdf-predictor-broken",
            Self::PredictorRowShort => "pdf-predictor-row-short",
            Self::PredictorRowTypeUnknown => "pdf-predictor-row-type-unknown",
            Self::ImageLeftEncoded => "pdf-image-left-encoded",
            Self::ImageIncomplete => "pdf-image-incomplete",
            Self::ImageTruncated => "pdf-image-truncated",
            Self::ImageMalformed => "pdf-image-malformed",
            Self::ImageUnsupported => "pdf-image-unsupported",
            Self::ImageTooLarge => "pdf-image-too-large",
            Self::ExternalStream => "pdf-external-stream",
            Self::StreamFileIgnored => "pdf-stream-file-ignored",
            Self::BudgetExhausted => "pdf-budget-exhausted",
            Self::DecoderMemoryRefused => "pdf-decoder-memory-refused",
            Self::EndMarkerMissing => "pdf-end-marker-missing",
            Self::FontProgramBroken => "pdf-font-program-broken",
            Self::FontSubstituted => "pdf-font-substituted",
            Self::FontTypeUnknown => "pdf-font-type-unknown",
            Self::CMapBroken => "pdf-cmap-broken",
            Self::CMapUnknown => "pdf-cmap-unknown",
            Self::FontGlyphRelocated => "pdf-font-glyph-relocated",
            Self::FontLocaFormatUndefined => "pdf-font-loca-format-undefined",
            Self::FontPostVersionUndefined => "pdf-font-post-version-undefined",
            Self::FontGlyphInvalid => "pdf-font-glyph-invalid",
            Self::FontGlyphBroken => "pdf-font-glyph-broken",
            Self::FontFaceUnreadable => "pdf-font-face-unreadable",
            Self::FontCodeUnmapped => "pdf-font-code-unmapped",
            Self::OperatorUnknown => "pdf-operator-unknown",
            Self::OperandsUnreadable => "pdf-operands-unreadable",
            Self::ResourceMissing => "pdf-resource-missing",
            Self::ColourSpaceUnreadable => "pdf-colour-space-unreadable",
            Self::FormTooDeep => "pdf-form-too-deep",
            Self::ContentSelfInvoking => "pdf-content-self-invoking",
            Self::ContentBroken => "pdf-content-broken",
            Self::DrawingTooDeep => "pdf-drawing-too-deep",
            Self::InterpretationExhausted => "pdf-interpretation-exhausted",
            Self::ImageRefused => "pdf-image-refused",
            Self::ShadingUnreadable => "pdf-shading-unreadable",
            Self::PatternUnreadable => "pdf-pattern-unreadable",
            Self::EncryptionNull => "pdf-encryption-null",
            Self::EncryptionMixed => "pdf-encryption-mixed",
            Self::DecryptionFailed => "pdf-decryption-failed",
            Self::PasswordUnprepared => "pdf-password-unprepared",
            Self::WrapperPayloadMalformed => "pdf-wrapper-payload-malformed",
        }
    }

    /// The code's class.
    #[must_use]
    pub const fn class(self) -> Class {
        match self {
            Self::HeaderMissing
            | Self::VersionUnknown
            | Self::SectionMissing
            | Self::CrossReferenceRebuilt
            | Self::EntryOffsetWrong
            | Self::EntryLengthNonstandard
            | Self::DuplicateObjectChosen
            | Self::TrailerChosen
            | Self::CatalogueChosen
            | Self::StreamLengthWrong
            | Self::IntegerFromReal
            | Self::TextStringUndecodable
            | Self::TextStringLittleEndian
            | Self::PredictorRowShort
            | Self::PageTreeRebuilt
            | Self::EndMarkerMissing
            | Self::FontProgramBroken
            | Self::FontSubstituted
            | Self::FontGlyphRelocated
            | Self::FontLocaFormatUndefined
            | Self::FontPostVersionUndefined
            | Self::ImageIncomplete
            | Self::EncryptionNull
            | Self::EncryptionMixed
            | Self::PasswordUnprepared => Class::Repaired,
            Self::SectionCycle
            | Self::SectionShort
            | Self::SectionBroken
            | Self::ValueUnreadable
            | Self::PredictorRowTypeUnknown
            | Self::ReferenceUnresolved
            | Self::ObjectStreamCycle
            | Self::ObjectStreamBroken
            | Self::PageTreeCycle
            | Self::FilterBroken
            | Self::ImageTruncated
            | Self::ImageMalformed
            | Self::ImageTooLarge
            | Self::PredictorBroken
            | Self::StreamFileIgnored
            | Self::FontTypeUnknown
            | Self::CMapBroken
            | Self::CMapUnknown
            | Self::FontGlyphInvalid
            | Self::FontGlyphBroken
            | Self::FontFaceUnreadable
            | Self::FontCodeUnmapped
            | Self::OperatorUnknown
            | Self::OperandsUnreadable
            | Self::ResourceMissing
            | Self::ColourSpaceUnreadable
            | Self::ContentSelfInvoking
            | Self::ContentBroken
            | Self::ImageRefused
            | Self::ShadingUnreadable
            | Self::PatternUnreadable
            | Self::DecryptionFailed
            | Self::WrapperPayloadMalformed => Class::Ignored,
            Self::SectionChainTooLong
            | Self::NestingTooDeep
            | Self::BudgetExhausted
            | Self::DecoderMemoryRefused
            | Self::FormTooDeep
            | Self::DrawingTooDeep
            | Self::InterpretationExhausted => Class::Exhausted,
            Self::FilterUnknown
            | Self::ImageLeftEncoded
            | Self::ImageUnsupported
            | Self::ExternalStream => Class::Unsupported,
        }
    }

    /// What the code says, in words that name nothing of the document.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of the 69 codes, one sentence each"
    )]
    pub const fn words(self) -> &'static str {
        match self {
            Self::HeaderMissing => "the file has no %PDF- header in its first kilobyte",
            Self::VersionUnknown => {
                "the header or the catalogue names no version of PDF; the header's or 1.0 was taken"
            }
            Self::SectionMissing => {
                "startxref is missing, or it, a /Prev or an /XRefStm points at no cross-reference section"
            }
            Self::CrossReferenceRebuilt => {
                "the cross-reference data could not be read and was rebuilt by scanning the file"
            }
            Self::EntryOffsetWrong => {
                "a cross-reference entry's offset does not hold its object; the scan's was taken"
            }
            Self::EntryLengthNonstandard => "a cross-reference entry is not 20 bytes long",
            Self::DuplicateObjectChosen => {
                "an object occurs more than once; the latest occurrence, or the catalogue chosen, was taken"
            }
            Self::TrailerChosen => {
                "the repair chose the latest trailer whose catalogue is there, a page tree's first"
            }
            Self::CatalogueChosen => {
                "no trailer names a catalogue; the latest catalogue object in the file was taken"
            }
            Self::SectionCycle => "the cross-reference chain revisits a section; the walk stopped",
            Self::SectionChainTooLong => "the cross-reference chain is longer than is read",
            Self::SectionShort => {
                "a cross-reference section's rows end before its size; the section was not read"
            }
            Self::SectionBroken => {
                "a cross-reference section breaks its form; the section was not read"
            }
            Self::StreamLengthWrong => {
                "a stream's /Length does not end at endstream; the keyword was searched for"
            }
            Self::ReferenceUnresolved => "a reference names an object the file does not have",
            Self::ObjectStreamCycle => "an object stream names itself; the member was left out",
            Self::ObjectStreamBroken => "an object stream's header or member could not be read",
            Self::PageTreeCycle => "the page tree revisits a node; the walk stopped there",
            Self::PageTreeRebuilt => "the page tree could not be read; pages were found by a scan",
            Self::NestingTooDeep => "objects are nested deeper than is read",
            Self::ValueUnreadable => {
                "a token in a dictionary or an array is no object; it was skipped or read as null"
            }
            Self::IntegerFromReal => {
                "a real stands where an integer is required; it was read toward zero"
            }
            Self::TextStringUndecodable => {
                "a text string holds bytes its encoding does not define; each run was read as U+FFFD"
            }
            Self::TextStringLittleEndian => {
                "a text string opens with FF FE, which the standard does not define; it was read as UTF-16LE"
            }
            Self::FilterUnknown => "a stream names a filter the specification does not define",
            Self::FilterBroken => "a filter's data broke its format; what came before stands",
            Self::PredictorBroken => {
                "a predictor's parameters are out of range; it was not applied"
            }
            Self::PredictorRowShort => {
                "the data end inside a predictor's row; the row was undone as far as it goes"
            }
            Self::PredictorRowTypeUnknown => {
                "a PNG predictor's row names no filter type; the row was left as stored"
            }
            Self::ImageLeftEncoded => {
                "an image stream was handed on encoded, as no codec was given"
            }
            Self::ImageIncomplete => {
                "an image's data end or break part of the way; it was decoded as far as they go, the rest filled"
            }
            Self::ImageTruncated => {
                "an image's data end before any of its rows; the image was refused, no row decoded"
            }
            Self::ImageMalformed => {
                "an image's data break their format before any of its rows; the image was refused, no row decoded"
            }
            Self::ImageUnsupported => {
                "an image's data use a part of their format that is not decoded; the image was refused, no row decoded"
            }
            Self::ImageTooLarge => {
                "an image's data state a size or a count past its decoder's bound; the image was refused, no row decoded"
            }
            Self::ExternalStream => "a stream's data lives in an external file, which is not read",
            Self::StreamFileIgnored => {
                "a stream's /F names no file; it was left out and the stream's own data read"
            }
            Self::BudgetExhausted => {
                "the document's budget stopped a decode, a table, a walk or a read"
            }
            Self::DecoderMemoryRefused => {
                "the document's budget refused a decoder's own memory; what came before stands"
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
            Self::FontGlyphRelocated => {
                "a TrueType program's loca does not give a glyph its data; the glyph was read by its own length"
            }
            Self::FontLocaFormatUndefined => {
                "a TrueType program's head gives an undefined loca format; loca was read by its length"
            }
            Self::FontPostVersionUndefined => {
                "a font program's post table has an undefined version; it was read as 3.0, without glyph names"
            }
            Self::FontGlyphInvalid => {
                "a glyph breaks the rules of its table; it is drawn as nothing"
            }
            Self::FontGlyphBroken => {
                "a glyph's outline broke off where it was read or drawn; what it drew before stands"
            }
            Self::FontFaceUnreadable => {
                "a face of the machine's fonts could not be read; a standard face draws the font"
            }
            Self::FontCodeUnmapped => {
                "a substitute's code stands for no one character its face draws; its glyph is drawn as nothing"
            }
            Self::OperatorUnknown => {
                "a content stream names an operator the standard does not define; it was skipped"
            }
            Self::OperandsUnreadable => {
                "an operator's operands are missing or of the wrong kind; it was skipped"
            }
            Self::ResourceMissing => {
                "an operator names a resource the page does not hold; it was skipped"
            }
            Self::ColourSpaceUnreadable => {
                "a colour space could not be read; its colours are drawn in DeviceGray"
            }
            Self::FormTooDeep => "a form is drawn inside more forms than are read; it was left out",
            Self::ContentSelfInvoking => {
                "a form, a pattern or a glyph draws itself; that drawing was left out"
            }
            Self::ContentBroken => {
                "a content stream breaks off at a token it cannot read; what follows was not drawn"
            }
            Self::DrawingTooDeep => {
                "clips and groups nest deeper than is drawn; what lies inside was left out"
            }
            Self::InterpretationExhausted => {
                "the document's budget stopped the page's interpretation; what was drawn before stands"
            }
            Self::ImageRefused => "an image could not be decoded at all; it was not drawn",
            Self::ShadingUnreadable => {
                "a shading could not be read as its type says; it was not drawn"
            }
            Self::PatternUnreadable => {
                "a pattern could not be read, or has more cells than are drawn; it was left out"
            }
            Self::EncryptionNull => {
                "a trailer's /Encrypt is null or names no object; the document is read as not encrypted"
            }
            Self::EncryptionMixed => {
                "an encrypted document holds content plain by its own crypt filters; it is read as it is"
            }
            Self::DecryptionFailed => {
                "a string or stream of an encrypted document does not decrypt under its key; it is left out"
            }
            Self::PasswordUnprepared => {
                "the password matched as typed, not in its revision's form; the writer skipped that step"
            }
            Self::WrapperPayloadMalformed => {
                "a wrapper's encrypted payload lacks or breaks its /EP, its filter or its file; it is not reported"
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
    /// The glyph of a font program it concerns, by its number in the
    /// program, where there is one.
    pub glyph: Option<u32>,
    /// How many glyphs of a font program it concerns beyond those said one
    /// by one: a program counts the rest of a kind past the few it names,
    /// so that one broken program fills no document's diagnostics.
    pub glyphs: Option<u32>,
    /// Why, beneath what the code says, where the code has more than one
    /// cause: the reader's own words, naming nothing of the document.
    pub cause: Option<&'static str>,
}

impl Diagnostic {
    /// `code`, with neither offset nor object.
    #[must_use]
    pub const fn new(code: Code) -> Self {
        Self {
            code,
            offset: None,
            object: None,
            glyph: None,
            glyphs: None,
            cause: None,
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

    /// The same, concerning the glyph `glyph` of a font program.
    #[must_use]
    pub const fn of_glyph(self, glyph: u32) -> Self {
        Self {
            glyph: Some(glyph),
            ..self
        }
    }

    /// The same, concerning `glyphs` glyphs of a font program beyond those
    /// said one by one.
    #[must_use]
    pub const fn of_glyphs(self, glyphs: u32) -> Self {
        Self {
            glyphs: Some(glyphs),
            ..self
        }
    }

    /// The same, `cause` beneath what its code says.
    #[must_use]
    pub const fn because(self, cause: &'static str) -> Self {
        Self {
            cause: Some(cause),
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
        if let Some(cause) = self.cause {
            write!(f, " ({cause})")?;
        }
        if let Some(object) = self.object {
            write!(f, ", object {} {}", object.number, object.generation)?;
        }
        if let Some(glyph) = self.glyph {
            write!(f, ", glyph {glyph}")?;
        }
        if let Some(glyphs) = self.glyphs {
            write!(f, ", {glyphs} more glyphs")?;
        }
        if let Some(offset) = self.offset {
            write!(f, ", at byte {offset}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Recorded {
    /// The diagnostics kept, each with how often it was recorded: what an
    /// entry put out by a smaller one brings to `not_kept`.
    kept: BTreeMap<Diagnostic, u64>,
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

    /// Records `diagnostic`, unless it is recorded already. Past
    /// [`MOST_DIAGNOSTICS`] the first in their order stay: a diagnostic
    /// after the last kept is counted, and one before it is kept in place
    /// of the last, whose recordings are counted then.
    pub fn record(&self, diagnostic: Diagnostic) {
        let mut recorded = self.recorded.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(times) = recorded.kept.get_mut(&diagnostic) {
            *times = times.saturating_add(1);
            return;
        }
        let put_out = if recorded.kept.len() < MOST_DIAGNOSTICS {
            recorded.kept.insert(diagnostic, 1);
            0
        } else if recorded
            .kept
            .last_key_value()
            .is_some_and(|(last, _)| diagnostic < *last)
        {
            recorded.kept.insert(diagnostic, 1);
            recorded.kept.pop_last().map_or(0, |(_, times)| times)
        } else {
            1
        };
        recorded.not_kept = recorded.not_kept.saturating_add(put_out);
    }

    /// The diagnostics kept, in their order (by code, then offset, then
    /// object, glyph and cause): the same file read the same way gives the
    /// same list, in whichever order and by however many threads it was
    /// read.
    #[must_use]
    pub fn kept(&self) -> Vec<Diagnostic> {
        let recorded = self.recorded.lock().unwrap_or_else(PoisonError::into_inner);
        recorded.kept.keys().copied().collect()
    }

    /// How often diagnostics that are not kept were recorded, repeats
    /// included: none exactly when at most [`MOST_DIAGNOSTICS`] distinct
    /// ones were met, and the same count for the same recordings in any
    /// order. Distinct ones are not counted: that would mean remembering
    /// each, without bound, for a file that brings millions.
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
            .keys()
            .any(|diagnostic| diagnostic.code == code)
    }
}
