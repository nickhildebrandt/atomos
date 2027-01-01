// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/cid.rs`; codes read by the `CMap`'s
//! code space, the glyph list between `ToUnicode` and the collection's UCS-2
//! `CMap`, the `S22PDF` reading of Chinese simple fonts, the choice of a
//! substitute by the collection's script, the diagnostics and the ordered maps
//! in place of `FxHash` maps are atomos's own.
//!
//! Composite fonts (ISO 32000-2 section 9.7): a Type 0 font, its `CMap`
//! and its one CIDFont.
//!
//! A string's codes are read by the `CMap`'s code space ranges (section
//! 9.7.6.2), one to four bytes each; the `CMap` maps a code to a CID, and
//! the CIDFont a CID to a glyph: through `/CIDToGIDMap` for a TrueType
//! program, by the program's own charset for a CID-keyed CFF program --
//! inversely through a `/CIDToGIDMap` where one is given, as Acrobat does
//! (pdf.js pull request 15563
//! (<https://github.com/mozilla/pdf.js/pull/15563>)) --, and as the glyph
//! number for any other. Widths come from `/W` and `/DW`, and in vertical
//! writing from `/W2` and `/DW2` (section 9.7.4.3).
//!
//! A CIDFont a document does not embed is drawn from a face of the
//! machine's fonts for its collection's script -- Adobe-Japan1 Japanese,
//! Adobe-GB1 simplified and Adobe-CNS1 traditional Chinese, Adobe-Korea1
//! Korean -- each glyph found by its Unicode value.
//!
//! **Chinese text in a simple font.** S22PDF, a Chinese PDF writer, wrote
//! text in code page 936 (GBK) with simple TrueType fonts it says are
//! `WinAnsiEncoding`, named by the GBK bytes of `SimSun`, `SimHei`,
//! `KaiTi`, `FangSong` and `LiSu`, the descriptor's `/FontName` a string where the
//! specification wants a name. Such a font is read as the composite font
//! it is: `GBK-EUC-H` over Adobe-GB1, as MuPDF reads it.

use std::collections::BTreeMap;
use std::sync::Arc;

use atomos_geometry::Vec2;
use atomos_pdf_syntax::diagnostic::{Code, Diagnostic};
use atomos_pdf_syntax::object::keys::{
    BASE_FONT, CID_TO_GID_MAP, CIDSYSTEMINFO, DESCENDANT_FONTS, DW, DW2, ENCODING, FONT_DESC,
    FONT_FILE, FONT_FILE2, FONT_FILE3, FONT_NAME, IDENTITY, MISSING_WIDTH, ORDERING, REGISTRY,
    SUPPLEMENT, USE_CMAP, W, W2,
};
use atomos_pdf_syntax::object::{self, Array, Dictionary, Name, Object, Stream};

use crate::cmap::{BfString, CMap, CMapName, CharacterCollection, Cid, CidFamily, WritingMode};
use crate::descriptor::Described;
use crate::font::{
    CID_TO_GID_PART, CMapUse, CharacterCode, DiagnosticSink, Fonts, GlyphId, Shared, stretch_factor,
};
use crate::glyph_list::glyph_name_to_unicode;
use crate::program::{FontProgram, ProgramKind};
use crate::standard::{StandardMatch, select_standard_font};
use crate::substitute::{Script, Synthesis};

/// The deepest chain of `/UseCMap` streams read.
const MOST_USED_CMAPS: u32 = 16;

/// The GBK bytes of the Chinese fonts S22PDF names: `SimSun`, `SimHei`,
/// `KaiTi_GB2312`, `FangSong_GB2312` and `LiSu`.
const CODE_PAGE_936_FONTS: [&[u8]; 5] = [
    b"\xCB\xCE\xCC\xE5",
    b"\xBA\xDA\xCC\xE5",
    b"\xBF\xAC\xCC\xE5_GB2312",
    b"\xB7\xC2\xCB\xCE_GB2312",
    b"\xC1\xA5\xCA\xE9",
];

/// A composite font.
#[derive(Debug)]
pub(crate) struct CompositeFont {
    program: FontProgram,
    horizontal: bool,
    default_width: f32,
    default_vertical: (f32, f32),
    widths: Widths<f32>,
    encoding: Shared<CMap>,
    to_unicode: UnicodeMap,
    vertical_widths: Widths<[f32; 3]>,
    cid_to_gid: Shared<CidToGidMap>,
    substituted: bool,
    synthesis: Synthesis,
    /// Where a code a substitute has no glyph for is said, of the font's
    /// dictionary.
    sink: DiagnosticSink,
}

impl CompositeFont {
    /// The Type 0 font `dictionary` describes, or none where its encoding or
    /// its CIDFont cannot be read, each said.
    pub(crate) fn new(dictionary: &Dictionary<'_>, fonts: &Fonts) -> Option<Self> {
        let Some(encoding) = dictionary.get::<Object<'_>>(ENCODING) else {
            fonts.said(Code::CMapUnknown, dictionary);
            return None;
        };
        let encoding = read_encoding(dictionary, &encoding, fonts, 0)?;
        let Some(cid_font) = dictionary
            .get::<Array<'_>>(DESCENDANT_FONTS)
            .and_then(|fonts| fonts.iter::<Dictionary<'_>>().next())
        else {
            fonts.said(Code::FontTypeUnknown, dictionary);
            return None;
        };
        let descriptor = cid_font
            .get::<Dictionary<'_>>(FONT_DESC)
            .unwrap_or_default();
        let collection = encoding
            .metadata()
            .character_collection
            .clone()
            .filter(|collection| collection.family != CidFamily::AdobeIdentity)
            .or_else(|| read_cid_system_info(&cid_font));
        let widths = cid_font
            .get::<Array<'_>>(W)
            .map_or_else(Widths::default, |array| read_widths(&array));
        let to_unicode = UnicodeMap::new(dictionary, collection.as_ref(), fonts);
        let (program, substituted, synthesis) =
            if let Ok(program) = load_program(dictionary, &descriptor, fonts) {
                (program, false, Synthesis::default())
            } else {
                let (program, synthesis) = substitute(
                    dictionary,
                    &descriptor,
                    collection.as_ref(),
                    &to_unicode,
                    widths.values(),
                    fonts,
                )?;
                (program, true, synthesis)
            };
        let vertical_widths = cid_font
            .get::<Array<'_>>(W2)
            .map_or_else(Widths::default, |array| read_vertical_widths(&array));
        let inverse = program.kind() == ProgramKind::Cff && program.is_cid_keyed();
        let cid_to_gid = CidToGidMap::new(&cid_font, inverse, fonts).unwrap_or_default();
        Some(Self {
            horizontal: encoding.metadata().writing_mode != Some(WritingMode::Vertical),
            program,
            default_width: cid_font.get::<f32>(DW).unwrap_or(1000.0),
            default_vertical: cid_font
                .get::<[f32; 2]>(DW2)
                .map_or((880.0, -1000.0), |[origin, advance]| (origin, advance)),
            widths,
            encoding,
            to_unicode,
            vertical_widths,
            cid_to_gid,
            substituted,
            synthesis,
            sink: fonts.sink(dictionary.object_identifier()),
        })
    }

    /// Whether `dictionary` is a simple TrueType font S22PDF wrote Chinese text
    /// with: not embedded, its `/BaseFont` one of the GBK names, its
    /// descriptor's `/FontName` a string.
    pub(crate) fn is_code_page_936(dictionary: &Dictionary<'_>) -> bool {
        let descriptor = dictionary
            .get::<Dictionary<'_>>(FONT_DESC)
            .unwrap_or_default();
        let embedded = [FONT_FILE, FONT_FILE2, FONT_FILE3]
            .into_iter()
            .any(|key| descriptor.contains_key(key));
        !embedded
            && descriptor.get::<object::String<'_>>(FONT_NAME).is_some()
            && dictionary
                .get::<Name<'_>>(BASE_FONT)
                .is_some_and(|name| CODE_PAGE_936_FONTS.contains(&&*name))
    }

    /// The simple TrueType font `dictionary` that S22PDF wrote, read as the
    /// composite font it is.
    pub(crate) fn code_page_936(dictionary: &Dictionary<'_>, fonts: &Fonts) -> Option<Self> {
        let encoding = Shared::Process(CMap::predefined(CMapName::from_bytes(b"GBK-EUC-H"))?);
        let collection = CharacterCollection {
            family: CidFamily::AdobeGB1,
            supplement: 2,
        };
        let descriptor = dictionary
            .get::<Dictionary<'_>>(FONT_DESC)
            .unwrap_or_default();
        let to_unicode = UnicodeMap::new(&Dictionary::empty(), Some(&collection), fonts);
        let (program, synthesis) = substitute(
            dictionary,
            &descriptor,
            Some(&collection),
            &to_unicode,
            std::iter::empty(),
            fonts,
        )?;
        Some(Self {
            program,
            horizontal: true,
            default_width: descriptor.get::<f32>(MISSING_WIDTH).unwrap_or(1000.0),
            default_vertical: (880.0, -1000.0),
            widths: Widths::default(),
            encoding,
            to_unicode,
            vertical_widths: Widths::default(),
            cid_to_gid: Shared::Process(Arc::new(CidToGidMap::Identity)),
            substituted: true,
            synthesis,
            sink: fonts.sink(dictionary.object_identifier()),
        })
    }

    /// The glyph of `code`: of a substitute, the glyph of the one
    /// character its text gives, else `.notdef`, which a substitute hides,
    /// said -- never the glyph of the CID's number, which is another
    /// face's.
    pub(crate) fn map_code(&self, code: CharacterCode) -> GlyphId {
        let Some(cid) = self.code_to_cid(code) else {
            return GlyphId::NOTDEF;
        };
        if self.substituted {
            let Some(glyph) = self.map_by_unicode(code, cid) else {
                self.sink.say(Diagnostic::new(Code::FontCodeUnmapped));
                return GlyphId::NOTDEF;
            };
            if self.wants_vertical_form(code, cid)
                && let Some(vertical) = self.program.vertical_glyph(glyph)
            {
                return vertical;
            }
            return glyph;
        }
        match self.program.kind() {
            ProgramKind::Cff if self.program.is_cid_keyed() => match &*self.cid_to_gid {
                CidToGidMap::Identity => self.program.glyph_by_cid(cid).unwrap_or(GlyphId::NOTDEF),
                // Acrobat applies a `/CIDToGIDMap` to a CFF program
                // inversely (pdf.js pull request 15563
                // (<https://github.com/mozilla/pdf.js/pull/15563>)).
                CidToGidMap::Mapped { inverse, .. } => {
                    GlyphId::new(inverse_cid(inverse, cid).unwrap_or(cid))
                }
            },
            ProgramKind::Sfnt | ProgramKind::Cff => self.cid_to_gid.map(cid),
            ProgramKind::Type1 => GlyphId::new(cid),
        }
    }

    /// The font's program.
    pub(crate) fn program(&self) -> FontProgram {
        self.program.clone()
    }

    /// Whether the font is drawn from a face the document did not embed.
    pub(crate) fn is_substituted(&self) -> bool {
        self.substituted
    }

    /// What its glyphs need beyond their outlines.
    pub(crate) fn synthesis(&self) -> Synthesis {
        self.synthesis
    }

    /// The horizontal scale that fits a substitute's `glyph` to the width
    /// `/W` states for its CID; `/DW` is not fitted to, which distorts.
    pub(crate) fn glyph_stretch(&self, glyph: GlyphId, code: CharacterCode) -> f64 {
        if self.substituted
            && let Some(cid) = self.code_to_cid(code)
            && let Some(actual) = self.program.advance_width(glyph)
            && let Some(expected) = self.widths.get(cid)
        {
            return stretch_factor(expected, actual);
        }
        1.0
    }

    /// How far `code` advances: horizontally by `/W` or `/DW`, vertically
    /// by `/W2` or `/DW2`.
    pub(crate) fn code_advance(&self, code: CharacterCode) -> Vec2 {
        let cid = self.code_to_cid(code).unwrap_or(0);
        if self.horizontal {
            Vec2::new(f64::from(self.horizontal_width(cid)), 0.0)
        } else if let Some([advance, _, _]) = self.vertical_widths.get(cid) {
            Vec2::new(0.0, f64::from(advance))
        } else {
            Vec2::new(0.0, f64::from(self.default_vertical.1))
        }
    }

    /// Whether the font writes horizontally.
    pub(crate) fn is_horizontal(&self) -> bool {
        self.horizontal
    }

    /// The code at the start of `bytes`, by the `CMap`'s code space.
    pub(crate) fn read_code(&self, bytes: &[u8]) -> Option<CharacterCode> {
        let (value, length) = self.encoding.read_code(bytes)?;
        Some(CharacterCode { value, length })
    }

    /// Where a glyph's origin lies from the point the text is at: in
    /// vertical writing, the position vector of `/W2` or `/DW2`
    /// (section 9.7.4.3), negated.
    pub(crate) fn origin_displacement(&self, code: CharacterCode) -> Vec2 {
        let cid = self.code_to_cid(code).unwrap_or(0);
        if self.horizontal {
            Vec2::default()
        } else if let Some([_, x, y]) = self.vertical_widths.get(cid) {
            Vec2::new(-f64::from(x), -f64::from(y))
        } else {
            Vec2::new(
                -f64::from(self.horizontal_width(cid)) / 2.0,
                -f64::from(self.default_vertical.0),
            )
        }
    }

    /// The text `code` stands for: `ToUnicode`'s, else the glyph name of
    /// its glyph, else the collection's UCS-2 `CMap`'s for its CID.
    pub(crate) fn char_code_to_unicode(&self, code: CharacterCode) -> Option<BfString> {
        if let UnicodeMap::ByCode(map) = &self.to_unicode
            && let Some(text) = lookup_unicode(map, code.value)
        {
            return Some(text);
        }
        if let Some(text) = self
            .program
            .glyph_name(self.map_code(code))
            .and_then(|name| glyph_name_to_unicode(&name, false))
        {
            return Some(text);
        }
        match &self.to_unicode {
            UnicodeMap::ByCid { ucs2, .. } => ucs2.lookup_bf_string(self.code_to_cid(code)?),
            UnicodeMap::ByCode(_) | UnicodeMap::None => None,
        }
    }

    /// Whether a vertical `CMap` gives `code` another CID than its
    /// horizontal base: the glyph then has a vertical form.
    fn wants_vertical_form(&self, code: CharacterCode, cid: Cid) -> bool {
        if self.horizontal {
            return false;
        }
        std::iter::successors(self.encoding.base(), |map| map.base())
            .find(|map| map.metadata().writing_mode != Some(WritingMode::Vertical))
            .is_some_and(|horizontal| {
                horizontal.lookup_cid_code(code.value, code.length) != Some(cid)
            })
    }

    fn code_to_cid(&self, code: CharacterCode) -> Option<Cid> {
        self.encoding.lookup_cid_code(code.value, code.length)
    }

    /// The substitute's glyph of `code`, by the Unicode value its text
    /// gives: one character, or one with a variation selector.
    fn map_by_unicode(&self, code: CharacterCode, cid: Cid) -> Option<GlyphId> {
        let text = match &self.to_unicode {
            UnicodeMap::None => return None,
            UnicodeMap::ByCode(map) => lookup_unicode(map, code.value)?,
            UnicodeMap::ByCid { ucs2, .. } => lookup_unicode(ucs2, cid)?,
        };
        let text = match text {
            BfString::Char(c) => return self.char_glyph(c),
            BfString::String(text) => text,
        };
        if !matches!(self.to_unicode, UnicodeMap::ByCid { .. })
            || self.program.kind() != ProgramKind::Sfnt
        {
            return None;
        }
        let mut chars = text.chars();
        match (chars.next(), chars.next(), chars.next()) {
            (Some(c), Some(selector), None) if is_variation_selector(selector) => self
                .program
                .cmap_variant_glyph(c, selector)
                .or_else(|| self.program.cmap_glyph(c)),
            _ => None,
        }
    }

    fn char_glyph(&self, c: char) -> Option<GlyphId> {
        self.program.char_glyph(c)
    }

    fn horizontal_width(&self, cid: Cid) -> f32 {
        self.widths.get(cid).unwrap_or(self.default_width)
    }
}

/// The most codes a composite font's text is read from to choose its
/// substitute: a font of more is judged by these.
const MOST_CHARACTERS: usize = 0x1_0000;

/// Where a composite font's text comes from.
#[derive(Debug)]
enum UnicodeMap {
    /// Neither `ToUnicode` nor a known collection.
    None,
    /// `ToUnicode`, by code.
    ByCode(Shared<CMap>),
    /// The collection's UCS-2 `CMap`, by CID.
    ByCid { ucs2: Shared<CMap> },
}

impl UnicodeMap {
    fn new(
        dictionary: &Dictionary<'_>,
        collection: Option<&CharacterCollection>,
        fonts: &Fonts,
    ) -> Self {
        if let Some(map) = fonts.to_unicode(dictionary) {
            return Self::ByCode(map);
        }
        collection
            .and_then(|collection| collection.family.ucs2_cmap())
            .and_then(CMap::predefined)
            .map_or(Self::None, |ucs2| Self::ByCid {
                ucs2: Shared::Process(ucs2),
            })
    }

    /// The first character of the text `ToUnicode` gives each code, of at
    /// most [`MOST_CHARACTERS`] codes.
    fn characters(&self) -> impl Iterator<Item = char> + '_ {
        // A collection's UCS-2 map is its whole repertoire, not the text.
        let map: Option<&CMap> = match self {
            Self::ByCode(map) => Some(map),
            Self::None | Self::ByCid { .. } => None,
        };
        map.into_iter().flat_map(|map| {
            map.bf_codes(MOST_CHARACTERS)
                .filter_map(|code| match map.lookup_bf_string(code)? {
                    BfString::Char(c) => Some(c),
                    BfString::String(text) => text.chars().next(),
                })
        })
    }
}

/// How a CIDFont of TrueType outlines maps CIDs to glyphs.
#[derive(Debug, Default)]
enum CidToGidMap {
    /// The CID is the glyph number.
    #[default]
    Identity,
    /// A stream of two-byte glyph numbers, one a CID.
    Mapped {
        forward: Vec<u16>,
        /// Glyph to CID, sorted by glyph, the last CID of a glyph kept;
        /// empty unless asked for.
        inverse: Vec<(u32, u32)>,
    },
}

impl CidToGidMap {
    /// `cid_font`'s map: none where it names none, or where its stream
    /// cannot be read whole within the budget -- the font then maps CIDs
    /// as [`Self::Identity`] does. A stream's map is read once and kept
    /// in the document's store, its decode and its size reserved.
    fn new(cid_font: &Dictionary<'_>, with_inverse: bool, fonts: &Fonts) -> Option<Shared<Self>> {
        if let Some(name) = cid_font.get::<Name<'_>>(CID_TO_GID_MAP) {
            return (&*name == IDENTITY).then(|| Shared::Process(Arc::new(Self::Identity)));
        }
        let stream = cid_font.get::<Stream<'_>>(CID_TO_GID_MAP)?;
        let part = CID_TO_GID_PART + u64::from(with_inverse);
        fonts
            .kept(&stream, part, |data, _| Ok(Self::read(data, with_inverse)))
            .ok()
    }

    /// The map the two-byte glyph numbers of `data` give, with its
    /// inverse where `with_inverse` asks for it, and the bytes it holds.
    fn read(data: &[u8], with_inverse: bool) -> (Self, usize) {
        let forward: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .take(usize::from(u16::MAX) + 1)
            .map(|pair| u16::from_be_bytes(*pair))
            .collect();
        let mut inverse = Vec::new();
        if with_inverse {
            // Latest CID first, so that the stable sort and the first of
            // each glyph keep the last CID that names it.
            inverse = (0_u32..)
                .zip(&forward)
                .map(|(cid, glyph)| (u32::from(*glyph), cid))
                .collect();
            inverse.reverse();
            inverse.sort_by_key(|(glyph, _)| *glyph);
            inverse.dedup_by_key(|(glyph, _)| *glyph);
            inverse.shrink_to_fit();
        }
        let size = forward
            .capacity()
            .saturating_mul(size_of::<u16>())
            .saturating_add(inverse.capacity().saturating_mul(size_of::<(u32, u32)>()))
            .saturating_add(size_of::<Self>());
        (Self::Mapped { forward, inverse }, size)
    }

    fn map(&self, cid: Cid) -> GlyphId {
        match self {
            Self::Identity => GlyphId::new(cid),
            Self::Mapped { forward, .. } => usize::try_from(cid)
                .ok()
                .and_then(|cid| forward.get(cid))
                .map_or(GlyphId::NOTDEF, |glyph| GlyphId::new(u32::from(*glyph))),
        }
    }
}

/// The last CID a map's `inverse` gives the glyph number `value`; none
/// where no CID is given it.
fn inverse_cid(inverse: &[(u32, u32)], value: u32) -> Option<u32> {
    inverse
        .binary_search_by_key(&value, |(own, _)| *own)
        .ok()
        .and_then(|place| inverse.get(place))
        .map(|(_, cid)| *cid)
}

/// The CIDFont's embedded program; `Err` where there is none it can read,
/// said where one was there.
fn load_program(
    dictionary: &Dictionary<'_>,
    descriptor: &Dictionary<'_>,
    fonts: &Fonts,
) -> Result<FontProgram, ()> {
    // The CIDFont's subtype is not asked: files pair it with the wrong
    // font file. `FontFile` is not allowed for a CIDFont, but Acrobat
    // reads it (PDFBOX-2599).
    let stream = descriptor
        .get::<Stream<'_>>(FONT_FILE2)
        .or_else(|| descriptor.get::<Stream<'_>>(FONT_FILE3))
        .or_else(|| descriptor.get::<Stream<'_>>(FONT_FILE))
        .ok_or(())?;
    fonts.load(&stream).map_err(|error| {
        fonts.said_because(Code::FontProgramBroken, dictionary, error.cause());
    })
}

/// The face that draws a CIDFont the document did not embed: the
/// standard face its name says, where it says one by name or family, its
/// collection is not of a CJK script and the face has a glyph for each
/// letter of its text; else a face of the machine's fonts for its
/// collection's script, or for the script of the letters the standard
/// face lacks, or of its text; else the standard face its name or its
/// descriptor comes nearest to.
fn substitute(
    dictionary: &Dictionary<'_>,
    descriptor: &Dictionary<'_>,
    collection: Option<&CharacterCollection>,
    to_unicode: &UnicodeMap,
    widths: impl IntoIterator<Item = f32>,
    fonts: &Fonts,
) -> Option<(FontProgram, Synthesis)> {
    let collected = collection.and_then(|collection| collection_script(&collection.family));
    // CJK fonts' names often hold "Sans" or "Serif" as well.
    let standard = select_standard_font(dictionary, descriptor)
        .filter(|(_, kind)| collected.is_none() || *kind != StandardMatch::Generic);
    // The text's letters, where its collection does not decide its script.
    let characters: Vec<char> = if collected.is_some() {
        Vec::new()
    } else {
        to_unicode.characters().collect()
    };
    let script = match (collected, standard) {
        (Some(script), _) => script,
        // The standard face draws the font where it has a glyph for each
        // letter its text shows; else a face of the script of the
        // letters it lacks does.
        (None, Some((font, StandardMatch::Exact | StandardMatch::Family))) => {
            let program = font.program()?;
            let lacked = Script::most_common(
                characters
                    .iter()
                    .copied()
                    .filter(|c| program.char_glyph(*c).is_none()),
            );
            let Some(script) = lacked else {
                return Some((program, Synthesis::default()));
            };
            script
        }
        (None, _) => Script::most_common(characters.iter().copied()).unwrap_or(Script::Latin),
    };
    fonts.said(Code::FontSubstituted, dictionary);
    let mut described = Described::new(dictionary, descriptor, widths);
    if let Some((font, _)) = standard {
        described.style_as(font);
    }
    let request = described.request(script);
    if let Some(face) = fonts.system().find_covering(&request, &characters)
        && let Some(program) = fonts.system_face(&face, dictionary)
    {
        return Some((program, Synthesis::for_face(&request, &face)));
    }
    let pick = standard.map_or_else(
        || crate::standard::pick_standard_font(&described),
        |(font, _)| font,
    );
    Some((pick.program()?, Synthesis::default()))
}

/// The script a character collection's CIDs are of.
fn collection_script(family: &CidFamily) -> Option<Script> {
    match family {
        CidFamily::AdobeJapan1 => Some(Script::Japanese),
        CidFamily::AdobeGB1 => Some(Script::ChineseSimplified),
        CidFamily::AdobeCNS1 => Some(Script::ChineseTraditional),
        CidFamily::AdobeKorea1 => Some(Script::Korean),
        _ => None,
    }
}

/// Widths by CID ranges, a later entry over an earlier one.
#[derive(Debug, Default)]
struct Widths<T> {
    ranges: BTreeMap<u32, (u32, T)>,
}

impl<T: Copy> Widths<T> {
    fn new(entries: Vec<(u32, u32, T)>) -> Self {
        let mut ranges = BTreeMap::new();
        for (first, last, value) in entries {
            // A range that reaches into this one keeps its part before it,
            // and its part after it.
            if let Some((&start, &(end, old))) = ranges.range(..first).next_back()
                && end >= first
            {
                ranges.insert(start, (first - 1, old));
                if end > last {
                    ranges.insert(last + 1, (end, old));
                }
            }
            while let Some((&start, &(end, old))) = ranges.range(first..=last).next() {
                ranges.remove(&start);
                if end > last {
                    ranges.insert(last + 1, (end, old));
                }
            }
            ranges.insert(first, (last, value));
        }
        Self { ranges }
    }

    fn values(&self) -> impl Iterator<Item = T> + '_ {
        self.ranges.values().map(|(_, value)| *value)
    }

    fn get(&self, cid: Cid) -> Option<T> {
        let (_, &(last, value)) = self.ranges.range(..=cid).next_back()?;
        (cid <= last).then_some(value)
    }
}

/// `/W`: `c [w1 w2 ...]` gives consecutive CIDs from `c` their widths,
/// `c_first c_last w` a range one width.
fn read_widths(array: &Array<'_>) -> Widths<f32> {
    let mut ranges = Vec::new();
    let mut items = array.items();
    while let Some(mut first) = items.next_as::<u32>() {
        match items.next_as::<Object<'_>>() {
            Some(Object::Array(widths)) => {
                for width in widths.iter::<f32>() {
                    ranges.push((first, first, width));
                    let Some(next) = first.checked_add(1) else {
                        return Widths::new(ranges);
                    };
                    first = next;
                }
            }
            Some(last) => {
                let (Some(last), Some(width)) = (last.cast::<u32>(), items.next_as::<f32>()) else {
                    break;
                };
                if first <= last {
                    ranges.push((first, last, width));
                }
            }
            None => break,
        }
    }
    Widths::new(ranges)
}

/// `/W2`: as `/W`, each entry three numbers -- the vertical advance and
/// the position vector's two coordinates.
fn read_vertical_widths(array: &Array<'_>) -> Widths<[f32; 3]> {
    let mut ranges = Vec::new();
    let mut items = array.items();
    while let Some(mut first) = items.next_as::<u32>() {
        match items.next_as::<Object<'_>>() {
            Some(Object::Array(widths)) => {
                let mut widths = widths.iter::<f32>();
                while let (Some(advance), Some(x), Some(y)) =
                    (widths.next(), widths.next(), widths.next())
                {
                    ranges.push((first, first, [advance, x, y]));
                    let Some(next) = first.checked_add(1) else {
                        return Widths::new(ranges);
                    };
                    first = next;
                }
            }
            Some(last) => {
                let (Some(last), Some(advance), Some(x), Some(y)) = (
                    last.cast::<u32>(),
                    items.next_as::<f32>(),
                    items.next_as::<f32>(),
                    items.next_as::<f32>(),
                ) else {
                    break;
                };
                if first <= last {
                    ranges.push((first, last, [advance, x, y]));
                }
            }
            None => break,
        }
    }
    Widths::new(ranges)
}

/// The CIDFont's `/CIDSystemInfo`.
fn read_cid_system_info(cid_font: &Dictionary<'_>) -> Option<CharacterCollection> {
    let info = cid_font.get::<Dictionary<'_>>(CIDSYSTEMINFO)?;
    let registry = info.get::<object::String<'_>>(REGISTRY)?;
    let ordering = info.get::<object::String<'_>>(ORDERING)?;
    Some(CharacterCollection {
        family: CidFamily::from_registry_ordering(&registry, &ordering),
        supplement: info.get::<i32>(SUPPLEMENT).unwrap_or(0),
    })
}

/// The `CMap` `/Encoding` names: a predefined one by name, or an
/// embedded stream over its `/UseCMap`.
fn read_encoding(
    dictionary: &Dictionary<'_>,
    object: &Object<'_>,
    fonts: &Fonts,
    depth: u32,
) -> Option<Shared<CMap>> {
    if depth >= MOST_USED_CMAPS {
        fonts.said(Code::CMapBroken, dictionary);
        return None;
    }
    match object {
        Object::Name(name) => {
            let map = CMap::predefined(CMapName::from_bytes(name));
            if map.is_none() {
                fonts.said(Code::CMapUnknown, dictionary);
            }
            map.map(Shared::Process)
        }
        Object::Stream(stream) => {
            let base = match stream.dictionary().get::<Object<'_>>(USE_CMAP) {
                Some(base @ (Object::Name(_) | Object::Stream(_))) => {
                    Some(read_encoding(dictionary, &base, fonts, depth + 1)?)
                }
                _ => None,
            };
            let map = fonts.cmap(stream, CMapUse::Encoding, |data, budget| match base {
                Some(base) => CMap::read_with_base(data, budget, base),
                None => CMap::read(data, budget),
            });
            fonts.said_unless_read(map, dictionary)
        }
        _ => {
            fonts.said(Code::CMapUnknown, dictionary);
            None
        }
    }
}

/// `ToUnicode`'s text for `code`: by `bfchar`/`bfrange`, else -- some
/// maps use `cidrange` (pdf.js issue 9367
/// (<https://github.com/mozilla/pdf.js/issues/9367>)) -- the CID it gives,
/// read as a Unicode value; none for U+0000, which some files map codes
/// to wrongly, as a simple font's.
fn lookup_unicode(map: &CMap, code: u32) -> Option<BfString> {
    map.lookup_bf_string(code)
        .or_else(|| {
            (1..=4)
                .find_map(|length| char::from_u32(map.lookup_cid_code(code, length)?))
                .map(BfString::Char)
        })
        .filter(|text| *text != BfString::Char('\0'))
}

/// Whether `c` is a variation selector (U+FE00..U+FE0F,
/// U+E0100..U+E01EF).
fn is_variation_selector(c: char) -> bool {
    matches!(u32::from(c), 0xFE00..=0xFE0F | 0xE_0100..=0xE_01EF)
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};
    use atomos_pdf_syntax::object::{self, Array, FromObject};

    use super::{
        CidToGidMap, Widths, collection_script, inverse_cid, is_variation_selector, lookup_unicode,
        read_vertical_widths, read_widths,
    };
    use crate::cmap::{BfString, CMap, CidFamily};
    use crate::substitute::Script;

    /// The object `bytes` hold as a `T`, read as bytes on their own are,
    /// by [`object::read`], and converted; none where they hold no object
    /// or one of another kind.
    fn detached<'a, T: FromObject<'a>>(bytes: &'a [u8]) -> Option<T> {
        object::read(bytes).ok()?.cast()
    }

    /// Verifies: REQ-PDF-35, REQ-PDF-46. Technique: partition. Oracle:
    /// specification (ISO 32000-2 Table 115: two bytes a CID, an odd last
    /// byte none; pdf.js pull request 15563
    /// (<https://github.com/mozilla/pdf.js/pull/15563>): a CID-keyed CFF
    /// program reads the map inversely, the last CID a glyph number is
    /// given winning; the map's size is its glyph numbers, its inverse and
    /// itself).
    #[test]
    fn a_cid_to_gid_map_s_inverse_keeps_the_last_cid_of_each_glyph_number() {
        let data = [0, 5, 0, 7, 0, 5, 0, 1, 9];
        let (map, size) = CidToGidMap::read(&data, true);
        assert_eq!(
            format!("{map:?}"),
            "Mapped { forward: [5, 7, 5, 1], inverse: [(1, 3), (5, 2), (7, 1)] }"
        );
        assert_eq!(
            size,
            4 * size_of::<u16>() + 3 * size_of::<(u32, u32)>() + size_of::<CidToGidMap>()
        );
        let inverse = [(1, 3), (5, 2), (7, 1)];
        assert_eq!(inverse_cid(&inverse, 5), Some(2));
        assert_eq!(inverse_cid(&inverse, 6), None);
        let (map, size) = CidToGidMap::read(&data, false);
        assert_eq!(
            format!("{map:?}"),
            "Mapped { forward: [5, 7, 5, 1], inverse: [] }"
        );
        assert_eq!(size, 4 * size_of::<u16>() + size_of::<CidToGidMap>());
    }

    /// Verifies: REQ-PDF-38. Technique: decision-table. Oracle:
    /// specification (section 9.10.2: a `bfchar` gives its text, a
    /// `cidrange` of a `ToUnicode` its CID read as Unicode, and U+0000 by
    /// either is no text).
    #[test]
    fn to_unicode_text_comes_by_bf_then_by_cid_and_never_as_nul() {
        let map = CMap::read(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              2 beginbfchar <0001> <0041> <0002> <0000> endbfchar \
              2 begincidrange <0010> <0010> 66 <0011> <0011> 0 endcidrange",
            &Budget::new(Limits::UNLIMITED),
        )
        .unwrap();
        assert_eq!(lookup_unicode(&map, 1), Some(BfString::Char('A')));
        assert_eq!(lookup_unicode(&map, 2), None);
        assert_eq!(lookup_unicode(&map, 0x10), Some(BfString::Char('B')));
        assert_eq!(lookup_unicode(&map, 0x11), None);
        assert_eq!(lookup_unicode(&map, 0x12), None);
    }

    /// Verifies: REQ-PDF-48. Technique: partition. Oracle: specification
    /// (ISO 32000-2 section 9.7.4.3, the two forms of `/W` and `/W2`).
    #[test]
    fn both_forms_of_w_and_w2_give_each_cid_its_width() {
        let widths = detached::<Array>(b"[1 [500 600] 10 12 700]")
            .map_or_else(Widths::default, |a| read_widths(&a));
        assert_eq!(widths.get(0), None);
        assert_eq!(widths.get(1), Some(500.0));
        assert_eq!(widths.get(2), Some(600.0));
        assert_eq!(widths.get(3), None);
        assert_eq!(widths.get(11), Some(700.0));
        assert_eq!(widths.get(13), None);
        let vertical = detached::<Array>(b"[1 [-1000 500 880] 5 6 -900 400 800]")
            .map_or_else(Widths::default, |a| read_vertical_widths(&a));
        assert_eq!(vertical.get(1), Some([-1000.0, 500.0, 880.0]));
        assert_eq!(vertical.get(6), Some([-900.0, 400.0, 800.0]));
        assert_eq!(vertical.get(2), None);
    }

    /// Verifies: REQ-PDF-48. Technique: boundary. Oracle:
    /// specification (a later range takes the CIDs it names from an
    /// earlier one, which keeps the rest on both sides).
    #[test]
    fn a_later_range_splits_an_earlier_one_it_falls_inside() {
        let widths = Widths::new(vec![(10, 20, 1.0), (14, 15, 2.0), (19, 30, 3.0)]);
        assert_eq!(widths.get(13), Some(1.0));
        assert_eq!(widths.get(14), Some(2.0));
        assert_eq!(widths.get(16), Some(1.0));
        assert_eq!(widths.get(18), Some(1.0));
        assert_eq!(widths.get(19), Some(3.0));
        assert_eq!(widths.get(30), Some(3.0));
        assert_eq!(widths.values().count(), 4);
    }

    /// Verifies: REQ-PDF-48. Technique: boundary. Oracle:
    /// specification (each entry of `/W` over every CID a 32-bit number
    /// names, the later ones taking theirs and leaving it the rest: its
    /// first and last CID, those inside the later entries' gaps and those
    /// past them).
    #[test]
    fn a_range_of_every_cid_split_by_later_entries_keeps_what_they_leave() {
        let widths = detached::<Array>(b"[0 4294967295 500 10 [600 700] 20 30 800 25 40 900]")
            .map_or_else(Widths::default, |a| read_widths(&a));
        let drawn = [0, 9, 10, 11, 12, 20, 24, 25, 40, 41, u32::MAX].map(|cid| widths.get(cid));
        let expected = [
            500.0, 500.0, 600.0, 700.0, 500.0, 800.0, 800.0, 900.0, 900.0, 500.0, 500.0,
        ]
        .map(Some);
        assert_eq!(drawn, expected);
    }

    /// Verifies: REQ-PDF-48. Technique: boundary. Oracle:
    /// specification (a later range that begins before an earlier one
    /// takes the CIDs they share and leaves the earlier its end; one that
    /// holds an earlier range whole replaces it).
    #[test]
    fn a_later_range_over_an_earlier_one_s_start_keeps_the_earlier_s_end() {
        let widths = Widths::new(vec![(10, 20, 1.0), (5, 15, 2.0)]);
        assert_eq!(widths.get(4), None);
        assert_eq!(widths.get(5), Some(2.0));
        assert_eq!(widths.get(15), Some(2.0));
        assert_eq!(widths.get(16), Some(1.0));
        assert_eq!(widths.get(20), Some(1.0));
        assert_eq!(widths.get(21), None);
        assert_eq!(widths.values().count(), 2);
        let widths = Widths::new(vec![(12, 13, 1.0), (10, 20, 2.0)]);
        assert_eq!(widths.get(12), Some(2.0));
        assert_eq!(widths.get(13), Some(2.0));
        assert_eq!(widths.values().count(), 1);
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: invariant (a
    /// `/W` or `/W2` that ends after a CID, or whose entry is broken or
    /// reversed, keeps the entries before it; a `/W2` run at the last CID
    /// ends without wrapping).
    #[test]
    fn a_w_or_w2_cut_short_or_broken_keeps_the_entries_before_it() {
        let widths =
            detached::<Array>(b"[1 [500] 7]").map_or_else(Widths::default, |a| read_widths(&a));
        assert_eq!(widths.get(1), Some(500.0));
        assert_eq!(widths.get(7), None);
        let vertical = |text: &[u8]| {
            detached::<Array>(text).map_or_else(Widths::default, |a| read_vertical_widths(&a))
        };
        let last = vertical(b"[4294967295 [-900 400 800 -800 300 700]]");
        assert_eq!(last.get(u32::MAX), Some([-900.0, 400.0, 800.0]));
        assert_eq!(last.get(0), None);
        let broken = vertical(b"[1 [-900 400 800] 5 6 /Name 400 800 8 8 -700 1 2]");
        assert_eq!(broken.get(1), Some([-900.0, 400.0, 800.0]));
        assert_eq!(broken.get(5), None);
        assert_eq!(broken.get(8), None);
        let reversed = vertical(b"[9 1 -900 400 800 2 2 -700 300 600]");
        assert_eq!(reversed.get(5), None);
        assert_eq!(reversed.get(2), Some([-700.0, 300.0, 600.0]));
        let cut = vertical(b"[1 [-900 400 800] 3]");
        assert_eq!(cut.get(1), Some([-900.0, 400.0, 800.0]));
        assert_eq!(cut.get(3), None);
    }

    /// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification
    /// (decision 0254 section 5: each CJK collection is of its script,
    /// and the other collections of none).
    #[test]
    fn each_cjk_collection_is_of_its_script_and_no_other_of_one() {
        let rows = [
            (CidFamily::AdobeJapan1, Some(Script::Japanese)),
            (CidFamily::AdobeGB1, Some(Script::ChineseSimplified)),
            (CidFamily::AdobeCNS1, Some(Script::ChineseTraditional)),
            (CidFamily::AdobeKorea1, Some(Script::Korean)),
            (CidFamily::AdobeIdentity, None),
        ];
        for (family, script) in rows {
            assert_eq!(collection_script(&family), script, "{family:?}");
        }
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: invariant
    /// (a CID never passes `u32::MAX`; a broken entry ends the reading).
    #[test]
    fn widths_at_the_last_cid_and_after_a_broken_entry_end_without_wrapping() {
        let widths = detached::<Array>(b"[4294967295 [1 2 3]]")
            .map_or_else(Widths::default, |a| read_widths(&a));
        assert_eq!(widths.get(u32::MAX), Some(1.0));
        assert_eq!(widths.get(0), None);
        let broken = detached::<Array>(b"[1 2 /Name 5 [9]]")
            .map_or_else(Widths::default, |a| read_widths(&a));
        assert_eq!(broken.get(5), None);
        let reversed =
            detached::<Array>(b"[9 1 500]").map_or_else(Widths::default, |a| read_widths(&a));
        assert_eq!(reversed.get(5), None);
    }

    /// Verifies: REQ-PDF-38. Technique: boundary. Oracle:
    /// specification (Unicode's variation selector blocks).
    #[test]
    fn variation_selectors_are_their_two_blocks_and_nothing_beside() {
        for c in ['\u{FE00}', '\u{FE0F}', '\u{E0100}', '\u{E01EF}'] {
            assert!(is_variation_selector(c));
        }
        for c in ['\u{FDFF}', '\u{FE10}', '\u{E00FF}', '\u{E01F0}', 'A'] {
            assert!(!is_variation_selector(c));
        }
    }
}
