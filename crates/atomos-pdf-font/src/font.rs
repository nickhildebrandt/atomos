// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/lib.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the fonts of a document read with its context -- programs kept in its
// store, every decode drawn from its budget, every substitution and broken
// program said --, every value read from a document handed out with the
// reservation of its bytes, the machine's fonts for substitutes, the
// identity of a glyph's program and the absence of hinting are atomos's own.

//! The fonts of a document, and their glyphs.

use std::any::Any;
use std::fmt::{Debug, Formatter};
use std::fs::File;
use std::io::Read as _;
use std::ops::Deref;
use std::sync::Arc;

use atomos_budget::{Budget, EntryKind, Key, Stop, Stored};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::diagnostic::{Code, Diagnostic, Diagnostics};
use atomos_pdf_syntax::object::keys::{
    MM_TYPE1, OPEN_TYPE, SUBTYPE, TO_UNICODE, TRUE_TYPE, TYPE0, TYPE1, TYPE3,
};
use atomos_pdf_syntax::object::{Dictionary, Name, ObjectIdentifier, Stream};
use kurbo::{BezPath, Vec2};

use crate::cmap::{self, BfString, CMap, CMapName};
use crate::composite::CompositeFont;
use crate::outline::{OutlineFont, OutlineSource};
use crate::program::{Error, FontProgram, Program};
use crate::standard::StandardFont;
use crate::substitute::{Face, Synthesis, SystemFonts};
use crate::true_type::TrueTypeFont;
use crate::type1::Type1Font;
use crate::type3::{Type3Font, Type3Glyph};

/// The bytes of a font program, shared.
pub type FontData = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// The units to the em every outline and every advance is given in.
pub const UNITS_PER_EM: f32 = 1000.0;

/// The fonts of one document: each read from its dictionary with the
/// document's context, substitutes drawn from the machine's fonts.
#[derive(Debug, Clone)]
pub struct Fonts {
    context: Context,
    system: Arc<SystemFonts>,
}

impl Fonts {
    /// The fonts of the document `context` is of, substitutes drawn from
    /// `system`.
    #[must_use]
    pub fn new(context: Context, system: Arc<SystemFonts>) -> Self {
        Self { context, system }
    }

    /// The font `dictionary` describes, by its `/Subtype`: none where it names
    /// no font type, or where a composite font's encoding or CIDFont
    /// cannot be read -- each said as a diagnostic.
    #[must_use]
    pub fn read<'a>(&self, dictionary: &Dictionary<'a>) -> Option<Font<'a>> {
        let Some(subtype) = dictionary.get::<Name<'_>>(SUBTYPE) else {
            self.said(Code::FontTypeUnknown, dictionary);
            return None;
        };
        let font = match &*subtype {
            TYPE1 | MM_TYPE1 => OutlineFont::Type1(Arc::new(Type1Font::new(dictionary, self))),
            // Viewers accept OpenType where a simple font names TrueType
            // (PDFBOX-5463).
            TRUE_TYPE | OPEN_TYPE if CompositeFont::is_code_page_936(dictionary) => {
                OutlineFont::Composite(Arc::new(CompositeFont::code_page_936(dictionary, self)?))
            }
            TRUE_TYPE | OPEN_TYPE => {
                OutlineFont::TrueType(Arc::new(TrueTypeFont::new(dictionary, self)))
            }
            TYPE0 => OutlineFont::Composite(Arc::new(CompositeFont::new(dictionary, self)?)),
            TYPE3 => {
                return Some(Font(Kind::Type3(Arc::new(Type3Font::new(
                    dictionary, self,
                )))));
            }
            _ => {
                self.said(Code::FontTypeUnknown, dictionary);
                return None;
            }
        };
        Some(Font(Kind::Outline(font)))
    }

    /// One of the standard 14 by itself, as a document's annotations and
    /// forms name them without a font dictionary.
    #[must_use]
    pub fn standard<'a>(&self, font: StandardFont) -> Font<'a> {
        Font(Kind::Outline(OutlineFont::Type1(Arc::new(
            Type1Font::standard(font),
        ))))
    }

    /// The machine's fonts substitutes are drawn from.
    pub(crate) fn system(&self) -> &SystemFonts {
        &self.system
    }

    /// Records `code` of the font `dictionary`.
    pub(crate) fn said(&self, code: Code, dictionary: &Dictionary<'_>) {
        self.sink(dictionary.object_identifier())
            .say(Diagnostic::new(code));
    }

    /// Records `code` of the font `dictionary`, `cause` beneath it.
    pub(crate) fn said_because(
        &self,
        code: Code,
        dictionary: &Dictionary<'_>,
        cause: &'static str,
    ) {
        self.sink(dictionary.object_identifier())
            .say(Diagnostic::new(code).because(cause));
    }

    /// Where what concerns `object` is said into the document's
    /// diagnostics, now or later.
    pub(crate) fn sink(&self, object: Option<ObjectIdentifier>) -> DiagnosticSink {
        DiagnosticSink {
            diagnostics: Arc::clone(self.context.diagnostics()),
            object,
        }
    }

    /// The program in `stream`, read once and kept in the document's
    /// store with the bytes its decode reserved, which the program holds
    /// for as long as any font holds it; what its reading and its drawing
    /// meet is said of the stream's object.
    ///
    /// # Errors
    ///
    /// Why it is not read, for the caller to say: the budget stopped its
    /// decode, or [`Program::read`]'s cause.
    pub(crate) fn load(&self, stream: &Stream<'_>) -> Result<FontProgram, Error> {
        let key = stream.object_identifier().map(store_key);
        if let Some(key) = &key
            && let Some(program) = self.context.store().get::<Program>(key)
        {
            return Ok(FontProgram::held(program));
        }
        let decoded = stream.decode(&self.context, None);
        if decoded.is_exhausted() {
            return Err(Error::DecodeStopped);
        }
        let (bytes, mut reservation) = decoded.into_parts();
        let sink = self.sink(stream.object_identifier());
        let program = Program::read(Arc::new(bytes), 0, Some(&mut reservation), Some(sink))?;
        Ok(FontProgram::held(
            self.hold(key, Stored::new(program, reservation)),
        ))
    }

    /// The program of the machine's face `face`, which a substitute for
    /// the font `dictionary` is drawn from: its file read once for the document
    /// and kept in its store, its bytes reserved from the document's budget
    /// for as long as any font holds the program (decision 0254 section 1).
    /// None where the file cannot be read or holds no font any more, said
    /// of `dictionary` with its cause, or where the budget refuses its bytes even
    /// after the store's eviction -- said, as every refusal of the budget
    /// is. What the face's glyphs meet when drawn is said of no object: the
    /// face is none of the document's.
    pub(crate) fn system_face(
        &self,
        face: &Face,
        dictionary: &Dictionary<'_>,
    ) -> Option<FontProgram> {
        let key = Key {
            kind: EntryKind::SystemFace,
            object: u64::try_from(face.place).ok()?,
            part: 0,
        };
        if let Some(program) = self.context.store().get::<Program>(&key) {
            return Some(FontProgram::held(program));
        }
        let unreadable = |cause| {
            self.said_because(Code::FontFaceUnreadable, dictionary, cause);
        };
        // A file whose length cannot be asked once it is open is one that
        // cannot be opened, as far as the face is concerned.
        let opened = File::open(&face.path).and_then(|file| Ok((file.metadata()?.len(), file)));
        let Ok((length, file)) = opened else {
            unreadable("its file cannot be opened");
            return None;
        };
        let Ok(mut reservation) = self.context.budget().reserve(length) else {
            self.said(Code::BudgetExhausted, dictionary);
            return None;
        };
        let mut bytes = Vec::with_capacity(usize::try_from(length).ok()?);
        if file.take(length).read_to_end(&mut bytes).is_err() {
            unreadable("its file cannot be read");
            return None;
        }
        let sink = self.sink(None);
        match Program::read(
            Arc::new(bytes),
            face.index,
            Some(&mut reservation),
            Some(sink),
        ) {
            Ok(program) => Some(FontProgram::held(
                self.hold(Some(key), Stored::new(program, reservation)),
            )),
            Err(error) => {
                unreadable(error.cause());
                None
            }
        }
    }

    /// `held` kept in the document's store under `key` and handed out as
    /// the store holds it, so that the store evicts it only once no font
    /// holds it; with no key -- a stream of no object -- handed out alone,
    /// its bytes given back when its last holder lets go.
    fn hold<T: Any + Send + Sync>(&self, key: Option<Key>, held: Stored<T>) -> Arc<Stored<T>> {
        match key {
            Some(key) => self.context.store().adopt(key, held),
            None => Arc::new(held),
        }
    }

    /// The `CMap` `parse` reads from the data of `stream` with the
    /// document's budget, read once as `use_` says and kept in the
    /// document's store with the bytes of its decode and of its mappings
    /// reserved.
    ///
    /// # Errors
    ///
    /// [`Refusal::Broken`] where `parse` refuses the data;
    /// [`Refusal::Stopped`] where the budget stopped its decode, its
    /// reading or its reservation, said then.
    pub(crate) fn cmap(
        &self,
        stream: &Stream<'_>,
        use_: CMapUse,
        parse: impl FnOnce(&[u8], &Budget) -> Result<CMap, cmap::Error>,
    ) -> Result<Shared<CMap>, Refusal> {
        self.kept(stream, use_.part(), |data, budget| {
            let map = parse(data, budget).map_err(|error| error.stop())?;
            let size = map.size();
            Ok((map, size))
        })
    }

    /// `map`, or none where it was refused: a broken map said of the font
    /// `dictionary`, one the budget stopped said already.
    pub(crate) fn said_unless_read(
        &self,
        map: Result<Shared<CMap>, Refusal>,
        dictionary: &Dictionary<'_>,
    ) -> Option<Shared<CMap>> {
        match map {
            Ok(map) => Some(map),
            Err(Refusal::Broken) => {
                self.said(Code::CMapBroken, dictionary);
                None
            }
            Err(Refusal::Stopped) => None,
        }
    }

    /// What `read` makes of the data of `stream` with the document's
    /// budget, read once and kept in the document's store as part `part`
    /// of the stream's object's entries, with the bytes of its decode and
    /// the size `read` gives the value reserved for as long as any font
    /// holds it. A stream of no object is read each time. `read` refuses
    /// the data with no stop, or with the budget's.
    ///
    /// # Errors
    ///
    /// [`Refusal::Broken`] where `read` refuses the data;
    /// [`Refusal::Stopped`] where the budget stopped its decode, `read`
    /// or the value's reservation -- said, as every refusal of the budget
    /// is.
    pub(crate) fn kept<T: Any + Send + Sync>(
        &self,
        stream: &Stream<'_>,
        part: u64,
        read: impl FnOnce(&[u8], &Budget) -> Result<(T, usize), Option<Stop>>,
    ) -> Result<Shared<T>, Refusal> {
        let key = stream.object_identifier().map(|object| Key {
            part,
            ..store_key(object)
        });
        if let Some(key) = &key
            && let Some(value) = self.context.store().get::<T>(key)
        {
            return Ok(Shared::Stored(value));
        }
        let decoded = stream.decode(&self.context, None);
        if decoded.is_exhausted() {
            return Err(Refusal::Stopped);
        }
        let (bytes, mut reservation) = decoded.into_parts();
        let (value, size) = match read(&bytes, self.context.budget()) {
            Ok(read) => read,
            Err(Some(stop)) => {
                self.stopped(stop, stream);
                return Err(Refusal::Stopped);
            }
            Err(None) => return Err(Refusal::Broken),
        };
        let size = u64::try_from(size).unwrap_or(u64::MAX);
        if let Err(exhausted) = reservation.grow(size) {
            self.stopped(Stop::Exhausted(exhausted), stream);
            return Err(Refusal::Stopped);
        }
        Ok(Shared::Stored(
            self.hold(key, Stored::new(value, reservation)),
        ))
    }

    /// Says the budget's stop of what `stream` was read into: its
    /// exhaustion as every refusal of the budget is; a stale request's
    /// stop is no fault of the document's and is said by no code.
    fn stopped(&self, stop: Stop, stream: &Stream<'_>) {
        if let Stop::Exhausted(_) = stop {
            let diagnostic = Diagnostic::new(Code::BudgetExhausted);
            self.context.record(match stream.object_identifier() {
                Some(object) => diagnostic.of(object),
                None => diagnostic,
            });
        }
    }

    /// `dictionary`'s `/ToUnicode`: a stream, or -- as some files have it
    /// (PDFJS-11915) -- the name of a predefined `CMap`; one that cannot
    /// be read is said and left out.
    pub(crate) fn to_unicode(&self, dictionary: &Dictionary<'_>) -> Option<Shared<CMap>> {
        if let Some(stream) = dictionary.get::<Stream<'_>>(TO_UNICODE) {
            let map = self.cmap(&stream, CMapUse::ToUnicode, CMap::read);
            return self.said_unless_read(map, dictionary);
        }
        let name = dictionary.get::<Name<'_>>(TO_UNICODE)?;
        let map = CMap::predefined(CMapName::from_bytes(&name));
        if map.is_none() {
            self.said(Code::CMapUnknown, dictionary);
        }
        map.map(Shared::Process)
    }
}

/// Where a font or its program says what it meets after it was read,
/// when the document's context is no longer at hand -- a glyph broken off
/// where it is drawn, a code a substitute has no glyph for: the document's
/// diagnostics and the object they concern.
#[derive(Debug, Clone)]
pub(crate) struct DiagnosticSink {
    diagnostics: Arc<Diagnostics>,
    object: Option<ObjectIdentifier>,
}

impl DiagnosticSink {
    /// Records `diagnostic`, of the sink's object where it has one: once,
    /// as the document's diagnostics record each.
    pub(crate) fn say(&self, diagnostic: Diagnostic) {
        self.diagnostics.record(match self.object {
            Some(object) => diagnostic.of(object),
            None => diagnostic,
        });
    }
}

/// Why a value read from a stream for the fonts is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The data is not what it is read as: the caller says so, by the code
    /// of what it read.
    Broken,
    /// The document's budget stopped its decode, its reading or its
    /// reservation: said already, as every refusal of the budget is.
    Stopped,
}

/// A value read for the fonts, shared between its holders: a document's,
/// held of its budget, or the process's own.
pub enum Shared<T> {
    /// Read from a document: the value and the reservation of its bytes in
    /// one allocation (`atomos_budget::Stored`), the very `Arc` the
    /// document's store keeps where it keeps it, so that the store evicts
    /// no entry a font still holds and the bytes come back to the budget
    /// only when the last holder lets go.
    Stored(Arc<Stored<T>>),
    /// The process's own, carrying no reservation: compiled into atomos --
    /// a predefined `CMap`, a face of the standard 14, the identity map of
    /// CIDs to glyphs -- read once and the same for every document, or
    /// made by a caller outside any document; no document read it, so no
    /// document's budget pays for it.
    Process(Arc<T>),
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Stored(held) => Self::Stored(Arc::clone(held)),
            Self::Process(value) => Self::Process(Arc::clone(value)),
        }
    }
}

impl<T> Deref for Shared<T> {
    type Target = T;

    fn deref(&self) -> &T {
        match self {
            Self::Stored(held) => held,
            Self::Process(value) => value,
        }
    }
}

impl<T: Debug> Debug for Shared<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        T::fmt(self, f)
    }
}

impl<T: Default> Default for Shared<T> {
    fn default() -> Self {
        Self::Process(Arc::default())
    }
}

/// What a `CMap` stream is read as: the parts of its object's entries in
/// the store, after the font program's part 0; a `/CIDToGIDMap` stream's
/// map is part [`CID_TO_GID_PART`] or the one after it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum CMapUse {
    /// A font's `/ToUnicode`.
    ToUnicode,
    /// A Type 0 font's `/Encoding`, its `/UseCMap` its base.
    Encoding,
}

impl CMapUse {
    /// Its part of the object's entries.
    fn part(self) -> u64 {
        match self {
            Self::ToUnicode => 1,
            Self::Encoding => 2,
        }
    }
}

/// The part of a `/CIDToGIDMap` stream's object's entries its map is kept
/// as, after the `CMap`s' 1 and 2: 3 for the map alone, 4 for the map with
/// its inverse, which a CID-keyed CFF program is read through.
pub(crate) const CID_TO_GID_PART: u64 = 3;

/// The store's key of a font program in the object `object`.
fn store_key(object: ObjectIdentifier) -> Key {
    Key {
        kind: EntryKind::Font,
        object: (u64::from(object.number) << 32) | u64::from(object.generation.cast_unsigned()),
        part: 0,
    }
}

/// A font of a document: cheap to clone, shared between threads.
#[derive(Debug, Clone)]
pub struct Font<'a>(Kind<'a>);

#[derive(Debug, Clone)]
enum Kind<'a> {
    Outline(OutlineFont),
    Type3(Arc<Type3Font<'a>>),
}

impl<'a> Font<'a> {
    /// The character code at the start of `bytes`: one byte for a simple
    /// font, one to four by its `CMap`'s code space for a composite font;
    /// none where `bytes` is empty.
    #[must_use]
    pub fn read_code(&self, bytes: &[u8]) -> Option<CharacterCode> {
        match &self.0 {
            Kind::Outline(font) => font.read_code(bytes),
            Kind::Type3(_) => bytes.first().copied().map(CharacterCode::single_byte),
        }
    }

    /// The glyph `code` shows; `.notdef` where it shows none.
    #[must_use]
    pub fn map_code(&self, code: CharacterCode) -> GlyphId {
        match &self.0 {
            Kind::Outline(font) => font.map_code(code),
            Kind::Type3(font) => font.map_code(code.low_byte()),
        }
    }

    /// The glyph `glyph` as `code` shows it.
    #[must_use]
    pub fn glyph(&self, glyph: GlyphId, code: CharacterCode) -> FontGlyph<'a> {
        match &self.0 {
            Kind::Outline(font) => FontGlyph::Outline(OutlineGlyph::new(font.clone(), glyph, code)),
            Kind::Type3(font) => FontGlyph::Type3(Type3Glyph::new(font.clone(), glyph, code.value)),
        }
    }

    /// The horizontal scale that fits a substitute's `glyph` to the width
    /// the document gives `code`; 1 for every glyph of an embedded font.
    #[must_use]
    pub fn glyph_stretch(&self, glyph: GlyphId, code: CharacterCode) -> f64 {
        match &self.0 {
            Kind::Outline(font) => font.glyph_stretch(glyph, code),
            Kind::Type3(_) => 1.0,
        }
    }

    /// How far `code` moves the text position, in units of
    /// [`UNITS_PER_EM`] to the em: along x in horizontal writing, along y
    /// in vertical writing.
    #[must_use]
    pub fn code_advance(&self, code: CharacterCode) -> Vec2 {
        match &self.0 {
            Kind::Outline(font) => font.code_advance(code),
            Kind::Type3(font) => Vec2::new(f64::from(font.glyph_width(code.value)), 0.0),
        }
    }

    /// Where the glyph's origin lies from the text position: nothing in
    /// horizontal writing, the position vector in vertical writing
    /// (ISO 32000-2 section 9.7.4.3).
    #[must_use]
    pub fn origin_displacement(&self, code: CharacterCode) -> Vec2 {
        match &self.0 {
            Kind::Outline(font) => font.origin_displacement(code),
            Kind::Type3(_) => Vec2::default(),
        }
    }

    /// Whether the font writes horizontally.
    #[must_use]
    pub fn is_horizontal(&self) -> bool {
        match &self.0 {
            Kind::Outline(font) => font.is_horizontal(),
            Kind::Type3(_) => true,
        }
    }

    /// The text `code` stands for (ISO 32000-2 section 9.10.2): by
    /// `ToUnicode`, then the glyph list, then the collection's UCS-2
    /// `CMap`; none where all fail, and the glyph is kept.
    #[must_use]
    pub fn unicode(&self, code: CharacterCode) -> Option<BfString> {
        match &self.0 {
            Kind::Outline(font) => font.char_code_to_unicode(code),
            Kind::Type3(font) => {
                Type3Glyph::new(font.clone(), GlyphId::NOTDEF, code.value).unicode()
            }
        }
    }
}

/// A glyph of a [`Font`].
#[derive(Debug, Clone)]
pub enum FontGlyph<'a> {
    /// A glyph drawn from an outline.
    Outline(OutlineGlyph),
    /// A glyph of a Type 3 font, a content stream of the font.
    Type3(Type3Glyph<'a>),
}

/// A glyph drawn from an outline.
#[derive(Debug, Clone)]
pub struct OutlineGlyph {
    id: GlyphId,
    source: OutlineSource,
    hidden: bool,
    font: OutlineFont,
    code: CharacterCode,
}

impl OutlineGlyph {
    fn new(font: OutlineFont, id: GlyphId, code: CharacterCode) -> Self {
        Self {
            id,
            source: font.source(),
            hidden: id == GlyphId::NOTDEF && font.hides_notdef(),
            font,
            code,
        }
    }

    /// The glyph's outline, [`UNITS_PER_EM`] units to the em, unhinted:
    /// empty for a substitute's `.notdef` and a glyph without one.
    #[must_use]
    pub fn outline(&self) -> BezPath {
        match &self.source {
            OutlineSource::Program(program) if !self.hidden => program.outline(self.id),
            _ => BezPath::new(),
        }
    }

    /// The identity of the glyph's program in this process: two glyphs
    /// of one number and identity have one outline.
    #[must_use]
    pub fn identity(&self) -> u64 {
        self.source.identity()
    }

    /// The text the glyph stands for.
    #[must_use]
    pub fn unicode(&self) -> Option<BfString> {
        self.font.char_code_to_unicode(self.code)
    }

    /// The glyph's number in its program.
    #[must_use]
    pub fn glyph_id(&self) -> GlyphId {
        self.id
    }

    /// The character code that chose the glyph.
    #[must_use]
    pub fn code(&self) -> CharacterCode {
        self.code
    }

    /// The width the font gives the glyph's code.
    #[must_use]
    pub fn advance_width(&self) -> Option<f32> {
        self.font.advance_width(self.code)
    }

    /// What a substitute's glyph needs beyond its outline: a stroke for
    /// the weight its face lacks, a shear for the slant.
    #[must_use]
    pub fn synthesis(&self) -> Synthesis {
        self.font.synthesis()
    }
}

/// The number of a glyph in its program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct GlyphId(u32);

impl GlyphId {
    /// `.notdef`, glyph 0.
    pub const NOTDEF: Self = Self(0);

    /// The glyph of number `id`.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// The glyph's number.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        self.0
    }

    /// The glyph as `skrifa` numbers it, for the program layer's calls.
    pub(crate) fn to_skrifa(self) -> skrifa::GlyphId {
        skrifa::GlyphId::new(self.0)
    }
}

/// A character code read from a string: its value, and the number of
/// bytes it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CharacterCode {
    /// The bytes' value, big-endian.
    pub value: u32,
    /// How many bytes it was read from, 1 to 4.
    pub length: u8,
}

impl CharacterCode {
    /// The code of one byte.
    #[must_use]
    pub const fn single_byte(byte: u8) -> Self {
        Self {
            value: byte as u32,
            length: 1,
        }
    }

    /// The code's last byte: a simple font's whole code.
    pub(crate) fn low_byte(self) -> u8 {
        self.value.to_be_bytes()[3]
    }
}

/// The scale that takes `actual` to `expected`; 1 where either is none to
/// scale by.
#[expect(
    clippy::float_cmp,
    reason = "a width the glyph already has exactly needs no scale; any other is scaled"
)]
pub(crate) fn stretch_factor(expected: f32, actual: f32) -> f64 {
    if actual != 0.0 && actual != expected && expected.is_finite() && actual.is_finite() {
        f64::from(expected / actual)
    } else {
        1.0
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use atomos_budget::{Budget, Cancelled, Exhausted, Limits as BudgetLimits, Resource, Stop};
    use atomos_pdf_syntax::context::{Context, Limits};
    use atomos_pdf_syntax::diagnostic::Code;
    use atomos_pdf_syntax::object::{Dictionary, Stream};

    use super::{CMapUse, CharacterCode, Fonts, GlyphId, Shared, stretch_factor};
    use crate::StandardFont;
    use crate::cmap::CMap;
    use crate::program::Error;
    use crate::substitute::SystemFonts;

    /// Verifies: REQ-PDF-46. Technique: state-transition, fault-injection.
    /// Oracle: specification (decision 0254 section 1: a program or `CMap`
    /// whose decode the budget stops is not read; one of a stream of no
    /// object is read each time, for the store keys by object).
    #[test]
    fn a_stream_the_budget_stops_is_not_read_and_one_of_no_object_is_read_each_time() {
        let budget = Budget::new(BudgetLimits {
            bytes: 1 << 20,
            work: u64::MAX,
        });
        let fonts = Fonts::new(
            Context::new(budget.clone(), Limits::DEFAULT),
            Arc::new(SystemFonts::empty()),
        );
        let program = Stream::new(StandardFont::Courier.face(), Dictionary::empty());
        let cmap = Stream::new(
            b"1 begincodespacerange <00> <FF> endcodespacerange",
            Dictionary::empty(),
        );
        let read = |stream: &Stream<'_>| fonts.cmap(stream, CMapUse::ToUnicode, CMap::read).ok();
        let rest = budget
            .reserve(budget.available(Resource::Bytes))
            .expect("the rest of the budget");
        assert_eq!(fonts.load(&program).err(), Some(Error::DecodeStopped));
        assert!(read(&cmap).is_none());
        drop(rest);
        let first = fonts.load(&program).expect("Courier's face");
        let again = fonts.load(&program).expect("Courier's face");
        assert_ne!(first.identity(), again.identity());
        assert!(read(&cmap).is_some());
    }

    /// Verifies: REQ-PDF-46. Technique: boundary, fault-injection.
    /// Oracle: specification (decision 0254 section 1: what is read from
    /// a stream is reserved beside its decode; a value the budget can
    /// hold the decode of but not beside it is refused, and the refusal
    /// said; with room it is read).
    #[test]
    fn a_value_the_budget_cannot_hold_beside_its_decode_is_refused_and_said() {
        let budget = Budget::new(BudgetLimits {
            bytes: 1 << 20,
            work: u64::MAX,
        });
        let context = Context::new(budget.clone(), Limits::DEFAULT);
        let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
        let data = [7_u8; 64];
        let stream = Stream::new(&data, Dictionary::empty());
        let read = || fonts.kept(&stream, 9, |data, _| Ok((data.len(), 1))).ok();
        let rest = budget
            .reserve(budget.available(Resource::Bytes) - 64)
            .expect("all but the decode's bytes");
        assert!(read().is_none());
        let said: Vec<Code> = context
            .diagnostics()
            .kept()
            .into_iter()
            .map(|diagnostic| diagnostic.code)
            .collect();
        assert_eq!(said, [Code::BudgetExhausted]);
        assert_eq!(budget.drawn(Resource::Bytes), (1 << 20) - 64);
        drop(rest);
        assert_eq!(read().as_deref(), Some(&64));
    }

    /// Verifies: REQ-PDF-46. Technique: partition, fault-injection.
    /// Oracle: specification (a reading the budget stops keeps nothing:
    /// its exhaustion is said by the budget's code, and a stale request's
    /// stop, no fault of the document's, by none).
    #[test]
    fn a_reading_the_budget_stops_keeps_nothing_and_says_only_its_exhaustion() {
        let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
        let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
        let data = [7_u8; 64];
        let stream = Stream::new(&data, Dictionary::empty());
        let said = || -> Vec<Code> {
            context
                .diagnostics()
                .kept()
                .into_iter()
                .map(|diagnostic| diagnostic.code)
                .collect()
        };
        let stale = fonts.kept(&stream, 9, |_, _| -> Result<(usize, usize), Option<Stop>> {
            Err(Some(Stop::Cancelled(Cancelled {
                generation: 0,
                current: 1,
            })))
        });
        assert!(stale.is_err());
        assert_eq!(said(), []);
        let exhausted = fonts.kept(&stream, 9, |_, _| -> Result<(usize, usize), Option<Stop>> {
            Err(Some(Stop::Exhausted(Exhausted {
                resource: Resource::Bytes,
                asked: 2,
                available: 1,
            })))
        });
        assert!(exhausted.is_err());
        assert_eq!(said(), [Code::BudgetExhausted]);
        let read = fonts.kept(&stream, 9, |data, _| Ok((data.len(), 1)));
        assert_eq!(read.ok().as_deref(), Some(&64));
    }

    /// Verifies: REQ-PDF-46. Technique: partition. Oracle: specification
    /// (a value is shown as itself, wherever it is held).
    #[test]
    fn a_shared_value_is_shown_as_itself() {
        assert_eq!(format!("{:?}", Shared::Process(Arc::new(7_u8))), "7");
    }

    /// Verifies: REQ-PDF-41. Technique: boundary. Oracle:
    /// specification (the scale is the document's width over the glyph's;
    /// nothing to scale by gives 1).
    #[test]
    fn a_glyph_is_scaled_by_the_document_s_width_over_its_own() {
        assert_eq!(stretch_factor(500.0, 250.0), 2.0);
        assert_eq!(stretch_factor(500.0, 0.0), 1.0);
        assert_eq!(stretch_factor(500.0, 500.0), 1.0);
        assert_eq!(stretch_factor(f32::INFINITY, 500.0), 1.0);
        assert_eq!(stretch_factor(500.0, f32::NAN), 1.0);
    }

    /// Verifies: REQ-PDF-35. Technique: partition. Oracle: specification
    /// (a simple font's code is one byte).
    #[test]
    fn a_single_byte_code_is_its_byte_and_its_low_byte_is_a_simple_font_s_code() {
        let code = CharacterCode::single_byte(0xC3);
        assert_eq!((code.value, code.length), (0xC3, 1));
        assert_eq!(code.low_byte(), 0xC3);
        let wide = CharacterCode {
            value: 0x1234,
            length: 2,
        };
        assert_eq!(wide.low_byte(), 0x34);
        assert_eq!(GlyphId::new(7).to_u32(), 7);
        assert_eq!(GlyphId::default(), GlyphId::NOTDEF);
        assert_eq!(GlyphId::new(9).to_skrifa().to_u32(), 9);
    }
}
