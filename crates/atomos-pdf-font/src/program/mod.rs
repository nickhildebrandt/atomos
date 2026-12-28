// SPDX-License-Identifier: Apache-2.0
//
// From hayro-font's `src/program/mod.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the program's identity by a serial number in place of
// a SipHash-128 of its bytes, the repaired `loca` drawn from the document's
// budget, the checked offsets and the absence of hinting are atomos's own.

//! A font program -- the bytes of a Type 1, CFF, TrueType or OpenType font
//! (ISO 32000-2 section 9.9) -- read by `skrifa`, its glyphs drawn
//! unhinted at one thousand units to the em (decision 0254 section 5).
//!
//! Two repairs of what real files embed, both upstream's: a TrueType
//! program whose `loca` table's offsets are out of order is rewritten with
//! its glyphs in order (the copy drawn from the document's budget), and an
//! OpenType program without a `maxp` table, which `skrifa` reads as
//! holding no glyphs, is read by its `CFF ` table alone. A program whose
//! `post` table has a version the specification does not define is
//! refused (pdf.js issue 9462), so that its font is substituted.

mod pen;

use std::fmt::{Debug, Formatter};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_budget::{Held, Reservation};
use kurbo::BezPath;
use skrifa::font::Kind;
use skrifa::raw::model::charmap::Encoding;
use skrifa::raw::ps::cff::CffFontRef;
use skrifa::raw::tables::gsub::{SingleSubst, SubstitutionSubtables};
use skrifa::raw::{FontRef, TableProvider};
use skrifa::{DrawMemory, Font, GlyphSource, GlyphSourceOrder, ScalerFont, Tag};

use crate::font::{FontData, GlyphId, Shared, UNITS_PER_EM};
use crate::tables::glyph_names;

pub(crate) use pen::OutlinePath;

/// The next program's identity.
static NEXT_IDENTITY: AtomicU64 = AtomicU64::new(1);

/// A font program, read; cheap to clone and shared between threads. A
/// program read from a document's bytes holds them of its budget for as
/// long as any clone lives ([`Shared::Held`]).
#[derive(Clone)]
pub(crate) struct FontProgram(Shared<Program>);

/// A font program as `skrifa` reads it, and its identity.
pub(crate) struct Program {
    identity: u64,
    font: Font,
    scaler: ScalerFont,
}

/// What kind of program it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgramKind {
    /// An SFNT: TrueType, or OpenType with TrueType or CFF outlines.
    Sfnt,
    /// A bare CFF program (`FontFile3` of subtype `Type1C` or
    /// `CIDFontType0C`).
    Cff,
    /// A Type 1 program (PFA or PFB).
    Type1,
}

/// The platform of a TrueType `cmap` subtable (ISO 32000-2 section 9.6.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmapPlatform {
    /// Platform 0, Unicode.
    Unicode,
    /// Platform 1, Macintosh.
    Macintosh,
    /// Platform 3, Microsoft.
    Windows,
    /// Any other.
    Other,
}

/// One `cmap` subtable of a program, with its platform and encoding.
pub(crate) struct CmapSubtable<'a> {
    font: &'a Font,
    platform: CmapPlatform,
    encoding_id: u16,
    encoding: Encoding,
}

impl Program {
    /// The program in `data`, its face `index` of a collection, or none
    /// where `skrifa` cannot read it. A repair of its `loca` table grows
    /// `reservation` by the bytes of the copy; without a reservation --
    /// the compiled-in faces, which are whole -- no copy is made.
    pub(crate) fn read(
        data: FontData,
        index: u32,
        reservation: Option<&mut Reservation>,
    ) -> Option<Self> {
        let data = reservation
            .and_then(|reservation| repaired_loca(&data, index, reservation))
            .unwrap_or(data);
        let mut font = Font::new(data.clone(), index)?;

        // Some embedded OpenType programs lack `maxp`, so skrifa finds no
        // glyphs in them.
        if matches!(font.kind(), Kind::Sfnt(..))
            && font.num_glyphs() == 0
            && let Some(cff) = cff_table_font(&data, index)
        {
            font = cff;
        }

        // A `post` version the specification does not define is refused;
        // skrifa would read it (pdf.js issue 9462).
        if matches!(font.kind(), Kind::Sfnt(..))
            && font.tables().post().is_ok_and(|post| {
                !matches!(post.version().to_major_minor(), (1 | 3, 0) | (2, 0 | 5))
            })
        {
            return None;
        }

        let scaler = ScalerFont::unhinted(font.clone(), Some(UNITS_PER_EM));
        Some(Self {
            // Ordering: Relaxed -- a sequence that makes identities unique; the
            // read-modify-write alone yields distinct values, and no other data is
            // published through it.
            identity: NEXT_IDENTITY.fetch_add(1, Ordering::Relaxed),
            font,
            scaler,
        })
    }
}

impl FontProgram {
    /// A program compiled into atomos, `data` its face `index`: the
    /// process's own, read once and shared by every document, no budget's
    /// ([`Shared::Process`]); none where `skrifa` cannot read it.
    pub(crate) fn compiled(data: FontData, index: u32) -> Option<Self> {
        Program::read(data, index, None).map(|program| Self(Shared::Process(Arc::new(program))))
    }

    /// The program `held` holds, its bytes held of a document's budget
    /// by the reservation beside it -- the very value the document's store
    /// keeps, where it keeps it.
    pub(crate) fn held(held: Arc<Held<Program>>) -> Self {
        Self(Shared::Held(held))
    }

    /// The program's identity in this process: two programs read from the
    /// same bytes twice have two.
    pub(crate) fn identity(&self) -> u64 {
        self.0.identity
    }

    /// What kind of program it is.
    pub(crate) fn kind(&self) -> ProgramKind {
        match self.font().kind() {
            Kind::Sfnt(..) => ProgramKind::Sfnt,
            Kind::Cff(..) => ProgramKind::Cff,
            Kind::Type1(_) => ProgramKind::Type1,
        }
    }

    /// Whether its outlines are CFF's, an OpenType program's included.
    pub(crate) fn has_cff_outlines(&self) -> bool {
        self.cff().is_some()
    }

    /// Whether its glyphs are named by CID (a CID-keyed CFF program).
    pub(crate) fn is_cid_keyed(&self) -> bool {
        self.font().is_cid_keyed()
    }

    /// The glyph the program names `name`.
    pub(crate) fn glyph_by_name(&self, name: &str) -> Option<GlyphId> {
        self.font()
            .glyph_by_name(name)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The name the program gives `glyph`, where it has one of its own
    /// (a name skrifa makes up, `gid12`, is none).
    pub(crate) fn glyph_name(&self, glyph: GlyphId) -> Option<String> {
        let name = self.font().glyph_name(glyph.to_skrifa())?;
        if name.is_synthesized() {
            return None;
        }
        Some(name.as_str().to_owned())
    }

    /// The glyph of a CID-keyed program for `cid`.
    pub(crate) fn glyph_by_cid(&self, cid: u32) -> Option<GlyphId> {
        self.font()
            .glyph_by_cid(cid)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The glyph the program's own encoding gives `code`: a Type 1
    /// program's `/Encoding`, a CFF program's encoding, an OpenType
    /// program's CFF table's.
    pub(crate) fn builtin_encoding_glyph(&self, code: u8) -> Option<GlyphId> {
        let font = self.font();
        let glyph = match font.kind() {
            Kind::Type1(program) => program.encoding()?.map(code),
            Kind::Cff(cff, _) => cff.encoding()?.map(code),
            Kind::Sfnt(..) => self.cff()?.encoding()?.map(code),
        };
        glyph.map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The name the program's own encoding gives `code`.
    pub(crate) fn builtin_encoding_glyph_name(&self, code: u8) -> Option<&str> {
        let font = self.font();
        match font.kind() {
            Kind::Type1(program) => program.encoding()?.glyph_name(code),
            Kind::Cff(cff, _) => cff_glyph_name(&cff, cff.encoding()?.map(code)?),
            Kind::Sfnt(..) => {
                let cff = self.cff()?;
                cff_glyph_name(cff, cff.encoding()?.map(code)?)
            }
        }
    }

    /// The glyph for the character `c`: by the `cmap` of an SFNT program,
    /// by the glyph list's name for `c` in a Type 1 or CFF program.
    pub(crate) fn char_glyph(&self, c: char) -> Option<GlyphId> {
        match self.kind() {
            ProgramKind::Sfnt => self.cmap_glyph(c),
            ProgramKind::Cff | ProgramKind::Type1 => {
                glyph_names::get_reverse(c).and_then(|name| self.glyph_by_name(name))
            }
        }
    }

    /// The glyph the program's `cmap` gives the character `c`.
    pub(crate) fn cmap_glyph(&self, c: char) -> Option<GlyphId> {
        self.font()
            .charmap()
            .map_unicode(c)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The glyph for `c` followed by the variation selector `selector`.
    pub(crate) fn cmap_variant_glyph(&self, c: char, selector: char) -> Option<GlyphId> {
        self.font()
            .charmap()
            .map_unicode_variant(c, selector)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The vertical form of `glyph`, by the program's `vert` feature's
    /// single substitutions.
    pub(crate) fn vertical_glyph(&self, glyph: GlyphId) -> Option<GlyphId> {
        let gsub = self.font().tables().gsub().ok()?;
        let features = gsub.feature_list().ok()?;
        let lookups = gsub.lookup_list().ok()?.lookups();
        let glyph = glyph.to_skrifa();
        features
            .feature_records()
            .iter()
            .filter(|record| record.feature_tag() == Tag::new(b"vert"))
            .filter_map(|record| record.feature(features.offset_data()).ok())
            .flat_map(|feature| feature.lookup_list_indices())
            .filter_map(|index| lookups.get(usize::from(index.get())).ok()?.subtables().ok())
            .filter_map(|subtables| match subtables {
                SubstitutionSubtables::Single(subtables) => Some(subtables),
                _ => None,
            })
            .flat_map(|subtables| subtables.iter().flatten())
            .find_map(|subtable| single_substitute(&subtable, glyph))
            .map(|glyph| GlyphId::new(u32::from(glyph)))
    }

    /// The program's `cmap` subtables, in its order.
    pub(crate) fn cmap_subtables(&self) -> Vec<CmapSubtable<'_>> {
        let charmap = self.font().charmap();
        charmap
            .encodings()
            .filter_map(|encoding| {
                let (platform, encoding_id) = encoding.sfnt_ids()?;
                Some(CmapSubtable {
                    font: self.font(),
                    platform: match platform {
                        0 => CmapPlatform::Unicode,
                        1 => CmapPlatform::Macintosh,
                        3 => CmapPlatform::Windows,
                        _ => CmapPlatform::Other,
                    },
                    encoding_id,
                    encoding,
                })
            })
            .collect()
    }

    /// The advance of `glyph`, in units of a thousand to the em: an SFNT
    /// program's `hmtx`, a Type 1 or CFF program's charstring width.
    pub(crate) fn advance_width(&self, glyph: GlyphId) -> Option<f32> {
        let font = self.font();
        if glyph.to_u32() >= font.num_glyphs() {
            return None;
        }
        let advance = font.glyph_metrics().h_advance(glyph.to_skrifa());
        let units = f32::from(font.units_per_em());
        (units > 0.0).then_some(advance * UNITS_PER_EM / units)
    }

    /// The outline of `glyph`, a thousand units to the em, unhinted; an
    /// empty path for a glyph without one or that cannot be drawn.
    pub(crate) fn outline(&self, glyph: GlyphId) -> BezPath {
        let mut path = OutlinePath::default();
        if let Some(outline) = self.0.scaler.outline(glyph.to_skrifa()) {
            // A program that breaks off mid-glyph keeps what it drew.
            let _drawn = outline.draw(DrawMemory::Scratch, &mut path);
        }
        path.into_path()
    }

    fn font(&self) -> &Font {
        &self.0.font
    }

    fn cff(&self) -> Option<&CffFontRef<'_>> {
        self.font()
            .outline_glyphs_with(GlyphSourceOrder::new(&[GlyphSource::Cff]))
            .cff_font()
    }
}

impl Debug for FontProgram {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FontProgram")
            .field("identity", &self.0.identity)
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl CmapSubtable<'_> {
    /// The subtable's platform.
    pub(crate) fn platform(&self) -> CmapPlatform {
        self.platform
    }

    /// The subtable's encoding of its platform.
    pub(crate) fn encoding_id(&self) -> u16 {
        self.encoding_id
    }

    /// The glyph the subtable gives `code`.
    pub(crate) fn map(&self, code: u32) -> Option<GlyphId> {
        self.font
            .charmap()
            .map_code(self.encoding, code)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }
}

/// The program in an SFNT's `CFF ` table alone.
fn cff_table_font(data: &FontData, index: u32) -> Option<Font> {
    let bytes = data.as_ref().as_ref();
    let record = *FontRef::from_index(bytes, index)
        .ok()?
        .table_directory()
        .table_records()
        .iter()
        .find(|record| record.tag() == Tag::new(b"CFF "))?;
    let start = usize::try_from(record.offset()).ok()?;
    let range = start..start.checked_add(usize::try_from(record.length()).ok()?)?;
    bytes.get(range.clone())?;
    let table: FontData = Arc::new(TableData {
        font: data.clone(),
        range,
    });
    Font::new(table, 0)
}

/// A TrueType program's bytes rewritten with its glyphs in the order of
/// its `loca` table, where the offsets are out of order or the format is
/// none the specification defines; the copy's bytes drawn from
/// `reservation`. None where the program needs no repair or cannot have
/// one.
fn repaired_loca(data: &FontData, index: u32, reservation: &mut Reservation) -> Option<FontData> {
    let font = FontRef::from_index(data.as_ref().as_ref(), index).ok()?;
    if font.ttc_index().is_some() {
        return None;
    }
    let format = font.head().ok()?.index_to_loc_format();
    let glyph_count = usize::from(font.maxp().ok()?.num_glyphs());
    let entries = glyph_count.checked_add(1)?;
    let is_long = match format {
        0 => false,
        1 => true,
        _ => font.table_data(Tag::new(b"loca"))?.len() >= entries.checked_mul(4)?,
    };
    let loca = font.loca(is_long).ok()?;
    if format <= 1 && loca.all_offsets_are_ascending() {
        return None;
    }

    let glyf = font.table_data(Tag::new(b"glyf"))?.as_bytes();
    let offsets = (0..entries)
        .map(|i| usize::try_from(loca.get_raw(i)?).ok())
        .collect::<Option<Vec<_>>>()?;
    let mut ends = offsets.clone();
    ends.push(glyf.len());
    ends.sort_unstable();
    ends.dedup();

    // Glyphs may share data, so the copy is bounded by twice the table.
    let bound = glyf.len().checked_mul(2)?;
    let grown = u64::try_from(bound.checked_add(entries.checked_mul(4)?)?).ok()?;
    reservation.grow(grown).ok()?;

    let mut new_glyf = Vec::with_capacity(glyf.len());
    let mut new_loca = Vec::with_capacity(entries.checked_mul(4)?);
    for pair in offsets.windows(2) {
        let (start, next) = (*pair.first()?, *pair.get(1)?);
        new_loca.extend_from_slice(&u32::try_from(new_glyf.len()).ok()?.to_be_bytes());
        let end = ends
            .get(ends.partition_point(|&offset| offset <= start)..)
            .and_then(<[usize]>::first)
            .map_or(start, |&end| end.min(glyf.len()));
        if next != start
            && let Some(glyph) = glyf.get(start..end)
            && new_glyf.len().checked_add(glyph.len())? <= bound
        {
            new_glyf.extend_from_slice(glyph);
        }
    }
    new_loca.extend_from_slice(&u32::try_from(new_glyf.len()).ok()?.to_be_bytes());

    let mut new_head = font.table_data(Tag::new(b"head"))?.as_bytes().to_vec();
    // indexToLocFormat, at byte 50 of `head`: long offsets.
    new_head
        .get_mut(50..52)?
        .copy_from_slice(&1_u16.to_be_bytes());

    let tables = font
        .table_directory()
        .table_records()
        .iter()
        .map(|record| {
            let tag = record.tag();
            let table = match &tag.to_be_bytes() {
                b"head" => &new_head,
                b"loca" => &new_loca,
                b"glyf" => new_glyf.as_slice(),
                _ => font.table_data(tag)?.as_bytes(),
            };
            Some((tag, table))
        })
        .collect::<Option<Vec<_>>>()?;

    // The other tables are the file's own, which a font lays out apart:
    // records that point at the same bytes again are refused, before
    // their copy is asked of the budget.
    let bytes = font.data().as_bytes();
    let kept = tables
        .iter()
        .filter(|(tag, _)| !matches!(&tag.to_be_bytes(), b"head" | b"loca" | b"glyf"))
        .try_fold(0_usize, |sum, (_, table)| sum.checked_add(table.len()))?;
    if kept > bytes.len() {
        return None;
    }
    // A sum past the address space saturates, and the budget refuses it.
    let total = tables.iter().fold(
        tables.len().saturating_mul(16).saturating_add(12),
        |sum, (_, table)| sum.saturating_add(table.len().next_multiple_of(4)),
    );
    reservation.grow(u64::try_from(total).ok()?).ok()?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(bytes.get(..12)?);
    let mut offset = tables.len().checked_mul(16)?.checked_add(12)?;
    for (tag, table) in &tables {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&u32::try_from(offset).ok()?.to_be_bytes());
        out.extend_from_slice(&u32::try_from(table.len()).ok()?.to_be_bytes());
        offset = offset.checked_add(table.len().next_multiple_of(4))?;
    }
    for (_, table) in &tables {
        out.extend_from_slice(table);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    Some(Arc::new(out))
}

/// A range of another program's bytes: an SFNT's `CFF ` table.
struct TableData {
    font: FontData,
    range: Range<usize>,
}

impl AsRef<[u8]> for TableData {
    fn as_ref(&self) -> &[u8] {
        // The range was checked against the bytes when it was made.
        self.font
            .as_ref()
            .as_ref()
            .get(self.range.clone())
            .unwrap_or_default()
    }
}

/// The glyph a single substitution gives `glyph`.
fn single_substitute(subtable: &SingleSubst<'_>, glyph: skrifa::GlyphId) -> Option<u16> {
    match subtable {
        SingleSubst::Format1(table) => {
            table.coverage().ok()?.get(glyph)?;
            let substitute = i64::from(glyph.to_u32()) + i64::from(table.delta_glyph_id());
            // The delta is taken modulo 65536 (OpenType, GSUB lookup type 1).
            u16::try_from(substitute.rem_euclid(65536)).ok()
        }
        SingleSubst::Format2(table) => {
            let index = table.coverage().ok()?.get(glyph)?;
            let substitute = table
                .substitute_glyph_ids()
                .get(usize::try_from(index).ok()?)?;
            Some(substitute.get().to_u16())
        }
        SingleSubst::Format3(_) | SingleSubst::Format4(_) => None,
    }
}

/// The name a non-CID CFF program's charset gives `glyph`.
fn cff_glyph_name<'a>(cff: &CffFontRef<'a>, glyph: skrifa::GlyphId) -> Option<&'a str> {
    if cff.is_cid() {
        return None;
    }
    let sid = cff.charset()?.string_id(glyph)?;
    std::str::from_utf8(cff.string(sid)?).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use atomos_budget::{Budget, Limits};
    use kurbo::BezPath;

    use super::repaired_loca;
    use crate::font::{FontData, GlyphId};
    use crate::standard::StandardFont;

    /// An SFNT of the tables `tables`, each record pointing at the bytes
    /// of the table `region` names in `regions`, sorted by tag.
    fn sfnt(regions: &[&[u8]], tables: &[([u8; 4], usize)]) -> Vec<u8> {
        let count = u16::try_from(tables.len()).unwrap();
        let mut file = vec![0, 1, 0, 0];
        file.extend_from_slice(&count.to_be_bytes());
        file.extend_from_slice(&[0; 6]);
        let mut offsets = Vec::new();
        let mut offset = 12 + 16 * tables.len();
        for region in regions {
            offsets.push(offset);
            offset += region.len().next_multiple_of(4);
        }
        for (tag, region) in tables {
            file.extend_from_slice(tag);
            file.extend_from_slice(&[0; 4]);
            file.extend_from_slice(&u32::try_from(offsets[*region]).unwrap().to_be_bytes());
            file.extend_from_slice(&u32::try_from(regions[*region].len()).unwrap().to_be_bytes());
        }
        for region in regions {
            file.extend_from_slice(region);
            file.resize(file.len().next_multiple_of(4), 0);
        }
        file
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: specification
    /// (OpenType's table directory: tables lie apart within the file; a
    /// directory whose other tables add up to more than the file points
    /// at the same bytes again, and its copy is refused).
    #[test]
    fn a_repair_copies_tables_that_lie_apart_and_refuses_records_of_the_same_bytes() {
        let mut head = vec![0; 54];
        head[50..52].copy_from_slice(&0_u16.to_be_bytes());
        let maxp = [0, 0, 0x50, 0, 0, 1];
        // Two short offsets, descending: 4 then 0.
        let loca = [0, 2, 0, 0];
        let glyf = [1, 2, 3, 4];
        let other = [7; 1000];
        let regions: [&[u8]; 5] = [&glyf, &head, &loca, &maxp, &other];
        let apart = sfnt(
            &regions,
            &[
                (*b"glyf", 0),
                (*b"head", 1),
                (*b"loca", 2),
                (*b"maxp", 3),
                (*b"zzz1", 4),
            ],
        );
        let overlapping = sfnt(
            &regions,
            &[
                (*b"glyf", 0),
                (*b"head", 1),
                (*b"loca", 2),
                (*b"maxp", 3),
                (*b"zzz1", 4),
                (*b"zzz2", 4),
            ],
        );
        let budget = Budget::new(Limits::UNLIMITED);

        let data: FontData = Arc::new(apart.clone());
        let mut reservation = budget.nothing();
        let repaired = repaired_loca(&data, 0, &mut reservation).unwrap();
        let repaired = repaired.as_ref().as_ref();
        // Five records; the tables padded: glyf 0 (the one glyph starts
        // at the table's end, so it has no bytes), head 56, loca 8 (two
        // long offsets), maxp 8, the other 1000.
        assert_eq!(repaired.len(), 12 + 5 * 16 + 56 + 8 + 8 + 1000);
        assert_eq!(repaired.get(..4), apart.get(..4));

        let data: FontData = Arc::new(overlapping);
        let mut reservation = budget.nothing();
        assert!(repaired_loca(&data, 0, &mut reservation).is_none());
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: specification
    /// (OpenType: `loca` holds one offset more than `maxp` counts glyphs,
    /// and every table record lies within the file; a program short of
    /// either has no repair, which reads past neither).
    #[test]
    fn a_repair_refuses_a_loca_short_of_its_glyphs_and_a_record_past_the_file() {
        let head = vec![0; 54];
        // Two short offsets, descending: 4 then 0.
        let loca = [0, 2, 0, 0];
        let glyf = [1, 2, 3, 4];
        let budget = Budget::new(Limits::UNLIMITED);
        let mut reservation = budget.nothing();

        // Three glyphs want four offsets; the table gives two.
        let maxp = [0, 0, 0x50, 0, 0, 3];
        let regions: [&[u8]; 4] = [&glyf, &head, &loca, &maxp];
        let short: FontData = Arc::new(sfnt(
            &regions,
            &[(*b"glyf", 0), (*b"head", 1), (*b"loca", 2), (*b"maxp", 3)],
        ));
        assert!(repaired_loca(&short, 0, &mut reservation).is_none());

        // One glyph, its offsets descending as a repair wants, and a fifth
        // record whose table runs past the file's end.
        let maxp = [0, 0, 0x50, 0, 0, 1];
        let other = [7; 4];
        let regions: [&[u8]; 5] = [&glyf, &head, &loca, &maxp, &other];
        let tables = [
            (*b"glyf", 0),
            (*b"head", 1),
            (*b"loca", 2),
            (*b"maxp", 3),
            (*b"zzz1", 4),
        ];
        let whole: FontData = Arc::new(sfnt(&regions, &tables));
        assert!(repaired_loca(&whole, 0, &mut reservation).is_some());
        let mut beyond = sfnt(&regions, &tables);
        // The fifth record's length: 12 bytes of header, four records of
        // 16 before it, 12 into its own.
        let length = 12 + 4 * 16 + 12;
        beyond[length..length + 4].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
        let beyond: FontData = Arc::new(beyond);
        assert!(repaired_loca(&beyond, 0, &mut reservation).is_none());
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: specification (a
    /// glyph number at or past the program's count of glyphs names none:
    /// it has no advance and draws nothing).
    #[test]
    fn a_glyph_past_the_program_s_count_has_no_advance_and_no_outline() {
        let program = StandardFont::Helvetica.program().unwrap();
        let past = GlyphId::new(u32::from(u16::MAX));
        assert_eq!(program.advance_width(past), None);
        assert_eq!(program.outline(past), BezPath::new());
        assert!(program.advance_width(GlyphId::new(1)).is_some());
        assert_ne!(program.outline(GlyphId::new(1)), BezPath::new());
    }
}
