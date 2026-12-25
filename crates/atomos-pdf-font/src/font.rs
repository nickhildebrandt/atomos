// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/lib.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the fonts of a document read with its context -- programs kept in its
// store, every decode drawn from its budget, every substitution and broken
// program said --, the machine's fonts for substitutes, the identity of a
// glyph's program and the absence of hinting are atomos's own.

//! The fonts of a document, and their glyphs.

use std::any::Any;
use std::fs::File;
use std::io::Read as _;
use std::sync::Arc;

use atomos_budget::{EntryKind, Key};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::diagnostic::{Code, Diagnostic};
use atomos_pdf_syntax::object::keys::{
    MM_TYPE1, OPEN_TYPE, SUBTYPE, TO_UNICODE, TRUE_TYPE, TYPE0, TYPE1, TYPE3,
};
use atomos_pdf_syntax::object::{Dict, Name, ObjectIdentifier, Stream};
use kurbo::{BezPath, Vec2};

use crate::cmap::{BfString, CMap, CMapName};
use crate::composite::CompositeFont;
use crate::outline::{OutlineFont, OutlineSource};
use crate::program::FontProgram;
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

    /// The font `dict` describes, by its `/Subtype`: none where it names
    /// no font type, or where a composite font's encoding or CIDFont
    /// cannot be read -- each said as a diagnostic.
    #[must_use]
    pub fn read<'a>(&self, dict: &Dict<'a>) -> Option<Font<'a>> {
        let Some(subtype) = dict.get::<Name<'_>>(SUBTYPE) else {
            self.said(Code::FontTypeUnknown, dict);
            return None;
        };
        let font = match &*subtype {
            TYPE1 | MM_TYPE1 => OutlineFont::Type1(Arc::new(Type1Font::new(dict, self))),
            // Viewers accept OpenType where a simple font names TrueType
            // (PDFBOX-5463).
            TRUE_TYPE | OPEN_TYPE if CompositeFont::is_code_page_936(dict) => {
                OutlineFont::Composite(Arc::new(CompositeFont::code_page_936(dict, self)?))
            }
            TRUE_TYPE | OPEN_TYPE => OutlineFont::TrueType(Arc::new(TrueTypeFont::new(dict, self))),
            TYPE0 => OutlineFont::Composite(Arc::new(CompositeFont::new(dict, self)?)),
            TYPE3 => return Some(Font(Kind::Type3(Arc::new(Type3Font::new(dict, self))))),
            _ => {
                self.said(Code::FontTypeUnknown, dict);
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

    /// Records `code` of the font `dict`.
    pub(crate) fn said(&self, code: Code, dict: &Dict<'_>) {
        let diagnostic = Diagnostic::new(code);
        self.context.record(match dict.obj_id() {
            Some(object) => diagnostic.of(object),
            None => diagnostic,
        });
    }

    /// The program in `stream`, read once and kept in the document's
    /// store with the bytes its decode reserved; none where the budget
    /// stopped its decode or `skrifa` cannot read it.
    pub(crate) fn load(&self, stream: &Stream<'_>) -> Option<FontProgram> {
        let key = stream.obj_id().map(store_key);
        if let Some(key) = &key
            && let Some(program) = self.context.store().get::<FontProgram>(key)
        {
            return Some(FontProgram::clone(&program));
        }
        let decoded = stream.decode(&self.context, None);
        if decoded.is_exhausted() {
            return None;
        }
        let (bytes, mut reservation) = decoded.into_parts();
        let program = FontProgram::new(Arc::new(bytes), 0, Some(&mut reservation))?;
        if let Some(key) = key {
            self.context
                .store()
                .adopt(key, Arc::new(program.clone()), reservation);
        }
        Some(program)
    }

    /// The program of the machine's face `face`, which a substitute for
    /// the font `dict` is drawn from: its file read once for the document
    /// and kept in its store, its bytes reserved from the document's budget
    /// (decision 0254 section 1). None where the file cannot be read or
    /// holds no font any more, or where the budget refuses its bytes even
    /// after the store's eviction -- said, as every refusal of the budget
    /// is.
    pub(crate) fn system_face(&self, face: &Face, dict: &Dict<'_>) -> Option<FontProgram> {
        let key = Key {
            kind: EntryKind::SystemFace,
            object: u64::try_from(face.place).ok()?,
            part: 0,
        };
        if let Some(program) = self.context.store().get::<FontProgram>(&key) {
            return Some(FontProgram::clone(&program));
        }
        let file = File::open(&face.path).ok()?;
        let length = file.metadata().ok()?.len();
        let Ok(mut reservation) = self.context.budget().reserve(length) else {
            self.said(Code::BudgetExhausted, dict);
            return None;
        };
        let mut bytes = Vec::with_capacity(usize::try_from(length).ok()?);
        file.take(length).read_to_end(&mut bytes).ok()?;
        let program = FontProgram::new(Arc::new(bytes), face.index, Some(&mut reservation))?;
        self.context
            .store()
            .adopt(key, Arc::new(program.clone()), reservation);
        Some(program)
    }

    /// The `CMap` `parse` reads from the data of `stream`, read once as
    /// `use` says and kept in the document's store with the bytes of its
    /// decode and of its mappings reserved; none where the budget stopped
    /// either or `parse` refuses the data.
    pub(crate) fn cmap(
        &self,
        stream: &Stream<'_>,
        use_: CMapUse,
        parse: impl FnOnce(&[u8]) -> Option<CMap>,
    ) -> Option<Arc<CMap>> {
        self.kept(stream, use_.part(), |data| {
            let map = parse(data)?;
            let size = map.size();
            Some((map, size))
        })
    }

    /// What `read` makes of the data of `stream`, read once and kept in
    /// the document's store as part `part` of the stream's object's
    /// entries, with the bytes of its decode and the size `read` gives
    /// the value reserved; none where the budget stopped either -- said,
    /// as every refusal of the budget is -- or `read` refuses the data. A
    /// stream of no object is read each time.
    pub(crate) fn kept<T: Any + Send + Sync>(
        &self,
        stream: &Stream<'_>,
        part: u64,
        read: impl FnOnce(&[u8]) -> Option<(T, usize)>,
    ) -> Option<Arc<T>> {
        let key = stream.obj_id().map(|object| Key {
            part,
            ..store_key(object)
        });
        if let Some(key) = &key
            && let Some(value) = self.context.store().get::<T>(key)
        {
            return Some(value);
        }
        let decoded = stream.decode(&self.context, None);
        if decoded.is_exhausted() {
            return None;
        }
        let (bytes, mut reservation) = decoded.into_parts();
        let (value, size) = read(&bytes)?;
        if reservation.grow(u64::try_from(size).ok()?).is_err() {
            let diagnostic = Diagnostic::new(Code::BudgetExhausted);
            self.context.record(match stream.obj_id() {
                Some(object) => diagnostic.of(object),
                None => diagnostic,
            });
            return None;
        }
        let value = Arc::new(value);
        if let Some(key) = key {
            self.context
                .store()
                .adopt(key, Arc::clone(&value), reservation);
        }
        Some(value)
    }

    /// `dict`'s `/ToUnicode`: a stream, or -- as some files have it
    /// (PDFJS-11915) -- the name of a predefined `CMap`; one that cannot
    /// be read is said and left out.
    pub(crate) fn to_unicode(&self, dict: &Dict<'_>) -> Option<Arc<CMap>> {
        if let Some(stream) = dict.get::<Stream<'_>>(TO_UNICODE) {
            let map = self.cmap(&stream, CMapUse::ToUnicode, |data| CMap::read(data).ok());
            if map.is_none() {
                self.said(Code::CMapBroken, dict);
            }
            return map;
        }
        let name = dict.get::<Name<'_>>(TO_UNICODE)?;
        let map = CMap::predefined(CMapName::from_bytes(&name));
        if map.is_none() {
            self.said(Code::CMapUnknown, dict);
        }
        map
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

    use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
    use atomos_pdf_syntax::context::{Context, Limits};
    use atomos_pdf_syntax::diagnostic::Code;
    use atomos_pdf_syntax::object::{Dict, Stream};

    use super::{CMapUse, CharacterCode, Fonts, GlyphId, stretch_factor};
    use crate::StandardFont;
    use crate::cmap::CMap;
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
        let program = Stream::new(StandardFont::Courier.face(), Dict::empty());
        let cmap = Stream::new(
            b"1 begincodespacerange <00> <FF> endcodespacerange",
            Dict::empty(),
        );
        let read = |stream: &Stream<'_>| {
            fonts.cmap(stream, CMapUse::ToUnicode, |data| CMap::read(data).ok())
        };
        let rest = budget
            .reserve(budget.available(Resource::Bytes))
            .expect("the rest of the budget");
        assert!(fonts.load(&program).is_none());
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
        let stream = Stream::new(&data, Dict::empty());
        let read = || fonts.kept(&stream, 9, |data| Some((data.len(), 1)));
        let rest = budget
            .reserve(budget.available(Resource::Bytes) - 64)
            .expect("all but the decode's bytes");
        assert_eq!(read(), None);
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
