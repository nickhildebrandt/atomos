// SPDX-License-Identifier: Apache-2.0

//! Font files the tests write themselves, laid out as ISO/IEC 14496-22
//! sections 4.5 and 4.6 lay out a font and a collection: the faces of a
//! machine's font directory, and the TrueType programs a document embeds.
//!
//! A face maps its characters, sorted, to the glyphs from 1 on. Every
//! glyph, `.notdef` too, is one closed rectangle of a width of its own
//! ([`rectangle`]), a thousand units to the em, so that an outline names
//! the glyph it was drawn from -- and, the box being no glyph of any other
//! program's, the face too.

use atomos_geometry::Rect;

/// A `cmap` subtable a face may have (section 5.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Subtable {
    /// Windows' Unicode: (3,1) of format 4 where every character lies in
    /// the basic plane, else (3,10) of format 12.
    Unicode,
    /// Windows' symbol encoding, (3,0) of format 4: a character below
    /// U+0100 at `0xF000` above its value.
    Symbol,
    /// Macintosh Roman, (1,0) of format 0: an ASCII character at its own
    /// value.
    MacRoman,
    /// The Unicode platform's basic plane, (0,3) of format 4.
    UnicodePlatform,
    /// The ISO platform's ISO 10646, (2,1) of format 4, which OpenType
    /// deprecates.
    Iso,
}

/// The `post` table a face has (section 5.2.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Post {
    /// Version 3: no glyph names.
    Unnamed,
    /// Version 2: every glyph named, [`glyph_name`] of its character.
    Named,
    /// A version the specification does not define, `0x0004_0000` say,
    /// with no data beyond the header.
    Version(u32),
}

/// How a face's `loca` table (section 5.3.2) finds its glyphs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Loca {
    /// Long offsets, ascending, `head` saying so.
    Long,
    /// Long offsets, `head`'s `indexToLocFormat` the value given: one the
    /// specification does not define (it defines 0 and 1).
    Format(i16),
    /// Long offsets, the glyphs' data stored in the reverse order, so
    /// that the offsets descend.
    Descending,
}

/// What a test face is made of.
#[derive(Debug, Clone)]
pub(crate) struct Design {
    pub(crate) family: &'static str,
    pub(crate) postscript: &'static str,
    pub(crate) weight: u16,
    pub(crate) italic: bool,
    /// The `OS/2` table's IBM family class, its class in the high byte:
    /// `0x0100` serifed, `0x0800` sans serif.
    pub(crate) class: i16,
    pub(crate) monospace: bool,
    /// The `OS/2` table's first code-page field.
    pub(crate) code_pages: u32,
    pub(crate) characters: Vec<char>,
    /// Every glyph's advance, a thousand units to the em.
    pub(crate) advance: u16,
    /// `head`'s `unitsPerEm`: 1000, the units every glyph is drawn in,
    /// unless a test gives a value the specification rules out.
    pub(crate) units_per_em: u16,
    pub(crate) subtables: Vec<Subtable>,
    pub(crate) post: Post,
    pub(crate) loca: Loca,
}

impl Design {
    /// A sans-serif face of `family`, regular, mapping `characters` by
    /// Unicode, every glyph advancing 500.
    pub(crate) fn new(family: &'static str, characters: &[char]) -> Self {
        Self {
            family,
            postscript: family,
            weight: 400,
            italic: false,
            class: 0x0800,
            monospace: false,
            code_pages: 0,
            characters: characters.to_vec(),
            advance: 500,
            units_per_em: 1000,
            subtables: vec![Subtable::Unicode],
            post: Post::Unnamed,
            loca: Loca::Long,
        }
    }

    /// This face with its PostScript name.
    pub(crate) fn named(mut self, postscript: &'static str) -> Self {
        self.postscript = postscript;
        self
    }

    /// This face of `weight`, slanting or not.
    pub(crate) fn styled(mut self, weight: u16, italic: bool) -> Self {
        self.weight = weight;
        self.italic = italic;
        self
    }

    /// This face with serifs.
    pub(crate) fn serifed(mut self) -> Self {
        self.class = 0x0100;
        self
    }

    /// This face with `subtables` as its `cmap`.
    pub(crate) fn mapped_by(mut self, subtables: &[Subtable]) -> Self {
        self.subtables = subtables.to_vec();
        self
    }

    /// This face with its glyphs named in a `post` table of version 2.
    pub(crate) fn with_glyph_names(mut self) -> Self {
        self.post = Post::Named;
        self
    }

    /// The face's characters, sorted, each once: the character of glyph
    /// `n` is the `n - 1`th.
    pub(crate) fn sorted_characters(&self) -> Vec<char> {
        let mut characters = self.characters.clone();
        characters.sort_unstable();
        characters.dedup();
        characters
    }

    /// The glyph the face maps `c` to.
    pub(crate) fn glyph(&self, c: char) -> u32 {
        let place = self
            .sorted_characters()
            .iter()
            .position(|mapped| *mapped == c)
            .unwrap_or_else(|| panic!("the face {} maps {c:?}", self.family));
        u32::try_from(place + 1).unwrap()
    }

    /// The number of the face's glyphs, `.notdef` with them.
    fn glyph_count(&self) -> u16 {
        u16::try_from(self.sorted_characters().len() + 1).unwrap()
    }

    /// This face's tables, sorted by tag as the table directory needs
    /// them.
    pub(crate) fn tables(&self) -> Vec<([u8; 4], Vec<u8>)> {
        let characters = self.sorted_characters();
        let (glyf, loca) = self.outlines();
        let mut tables = vec![
            (*b"OS/2", self.os2()),
            (*b"cmap", self.cmap(&characters)),
            (*b"glyf", glyf),
            (*b"head", self.head()),
            (*b"hhea", self.hhea()),
            (*b"hmtx", self.hmtx()),
            (*b"loca", loca),
            (*b"maxp", self.maxp()),
            (*b"name", self.name()),
            (*b"post", self.post(&characters)),
        ];
        tables.sort_by_key(|(tag, _)| *tag);
        tables
    }

    /// The `head` table (section 5.2.4): a thousand units to the em, the
    /// style in `macStyle`, long `loca` offsets.
    fn head(&self) -> Vec<u8> {
        let mut table = Vec::new();
        table.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
        table.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
        table.extend_from_slice(&0_u32.to_be_bytes());
        table.extend_from_slice(&0x5F0F_3CF5_u32.to_be_bytes());
        table.extend_from_slice(&0_u16.to_be_bytes());
        table.extend_from_slice(&self.units_per_em.to_be_bytes());
        table.extend_from_slice(&[0; 16]);
        table.extend_from_slice(&[0; 8]);
        let style = u16::from(self.weight >= 700) | (u16::from(self.italic) << 1);
        table.extend_from_slice(&style.to_be_bytes());
        table.extend_from_slice(&[0; 4]);
        let format: i16 = match self.loca {
            Loca::Long | Loca::Descending => 1,
            Loca::Format(format) => format,
        };
        table.extend_from_slice(&format.to_be_bytes());
        table.extend_from_slice(&0_i16.to_be_bytes());
        table
    }

    /// The `hhea` table (section 5.2.5): one metric a glyph.
    fn hhea(&self) -> Vec<u8> {
        let mut table = Vec::new();
        table.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
        for field in [800_i16, -200, 0] {
            table.extend_from_slice(&field.to_be_bytes());
        }
        table.extend_from_slice(&self.advance.to_be_bytes());
        for field in [50_i16, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0] {
            table.extend_from_slice(&field.to_be_bytes());
        }
        table.extend_from_slice(&self.glyph_count().to_be_bytes());
        table
    }

    /// The `hmtx` table (section 5.2.6): every glyph's advance, its left
    /// side bearing its rectangle's.
    fn hmtx(&self) -> Vec<u8> {
        let mut table = Vec::new();
        for _ in 0..self.glyph_count() {
            table.extend_from_slice(&self.advance.to_be_bytes());
            table.extend_from_slice(&LEFT.to_be_bytes());
        }
        table
    }

    /// The `maxp` table of version 1.0 (section 5.2.9): one contour of
    /// four points a glyph.
    fn maxp(&self) -> Vec<u8> {
        let mut table = Vec::new();
        table.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
        table.extend_from_slice(&self.glyph_count().to_be_bytes());
        for field in [4_u16, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0] {
            table.extend_from_slice(&field.to_be_bytes());
        }
        table
    }

    /// The `glyf` and `loca` tables (sections 5.3.3 and 5.3.2).
    fn outlines(&self) -> (Vec<u8>, Vec<u8>) {
        let count = u32::from(self.glyph_count());
        let order: Vec<u32> = match self.loca {
            Loca::Long | Loca::Format(_) => (0..count).collect(),
            Loca::Descending => (0..count).rev().collect(),
        };
        let mut glyf = Vec::new();
        let mut offsets = vec![0_u32; usize::try_from(count).unwrap() + 1];
        for glyph in order {
            offsets[usize::try_from(glyph).unwrap()] = u32::try_from(glyf.len()).unwrap();
            glyf.extend_from_slice(&rectangle_glyph(glyph));
        }
        offsets[usize::try_from(count).unwrap()] = u32::try_from(glyf.len()).unwrap();
        let loca = offsets
            .iter()
            .flat_map(|offset| offset.to_be_bytes())
            .collect();
        (glyf, loca)
    }

    /// The `cmap` table (section 5.2.2) of the face's subtables, each
    /// mapping the face's `characters`, sorted, to the glyphs from 1 on.
    fn cmap(&self, characters: &[char]) -> Vec<u8> {
        let glyphs = characters.iter().zip(1_u32..);
        let mut subtables: Vec<(u16, u16, Vec<u8>)> = self
            .subtables
            .iter()
            .map(|subtable| match subtable {
                Subtable::Unicode if characters.iter().all(|c| u32::from(*c) < 0xFFFF) => {
                    let pairs: Vec<(u32, u32)> =
                        glyphs.clone().map(|(c, g)| (u32::from(*c), g)).collect();
                    (3, 1, format_4(&pairs))
                }
                Subtable::Unicode => {
                    let pairs: Vec<(u32, u32)> =
                        glyphs.clone().map(|(c, g)| (u32::from(*c), g)).collect();
                    (3, 10, format_12(&pairs))
                }
                Subtable::Symbol => {
                    let pairs: Vec<(u32, u32)> = glyphs
                        .clone()
                        .filter(|(c, _)| u32::from(**c) < 0x100)
                        .map(|(c, g)| (0xF000 + u32::from(*c), g))
                        .collect();
                    (3, 0, format_4(&pairs))
                }
                Subtable::MacRoman => {
                    let mut table = Vec::new();
                    for field in [0_u16, 262, 0] {
                        table.extend_from_slice(&field.to_be_bytes());
                    }
                    let mut array = [0_u8; 256];
                    for (c, glyph) in glyphs.clone().filter(|(c, _)| c.is_ascii()) {
                        array[usize::from(u8::try_from(*c).unwrap())] =
                            u8::try_from(glyph).unwrap();
                    }
                    table.extend_from_slice(&array);
                    (1, 0, table)
                }
                Subtable::UnicodePlatform | Subtable::Iso => {
                    let pairs: Vec<(u32, u32)> = glyphs
                        .clone()
                        .filter(|(c, _)| u32::from(**c) < 0xFFFF)
                        .map(|(c, g)| (u32::from(*c), g))
                        .collect();
                    let (platform, encoding) = if *subtable == Subtable::Iso {
                        (2, 1)
                    } else {
                        (0, 3)
                    };
                    (platform, encoding, format_4(&pairs))
                }
            })
            .collect();
        subtables.sort_by_key(|(platform, encoding, _)| (*platform, *encoding));
        let count = u16::try_from(subtables.len()).unwrap();
        let mut table = Vec::new();
        table.extend_from_slice(&0_u16.to_be_bytes());
        table.extend_from_slice(&count.to_be_bytes());
        let mut offset = 4 + 8 * u32::from(count);
        for (platform, encoding, body) in &subtables {
            table.extend_from_slice(&platform.to_be_bytes());
            table.extend_from_slice(&encoding.to_be_bytes());
            table.extend_from_slice(&offset.to_be_bytes());
            offset += u32::try_from(body.len()).unwrap();
        }
        for (_, _, body) in subtables {
            table.extend_from_slice(&body);
        }
        table
    }

    /// The `OS/2` table of version 4 (section 5.2.7).
    fn os2(&self) -> Vec<u8> {
        let mut table = Vec::new();
        table.extend_from_slice(&4_u16.to_be_bytes());
        table.extend_from_slice(&500_i16.to_be_bytes());
        table.extend_from_slice(&self.weight.to_be_bytes());
        table.extend_from_slice(&5_u16.to_be_bytes());
        table.extend_from_slice(&[0; 22]);
        table.extend_from_slice(&self.class.to_be_bytes());
        table.extend_from_slice(&[0; 10]);
        table.extend_from_slice(&[0; 16]);
        table.extend_from_slice(b"TEST");
        let selection = if self.italic {
            1
        } else if self.weight >= 700 {
            1 << 5
        } else {
            1 << 6
        };
        table.extend_from_slice(&u16::to_be_bytes(selection));
        table.extend_from_slice(&[0; 14]);
        table.extend_from_slice(&self.code_pages.to_be_bytes());
        table.extend_from_slice(&[0; 14]);
        table
    }

    /// The `name` table of format 0 (section 5.2.8): family, subfamily,
    /// full and PostScript names, Windows Unicode, English.
    fn name(&self) -> Vec<u8> {
        let subfamily = match (self.weight >= 700, self.italic) {
            (false, false) => "Regular",
            (true, false) => "Bold",
            (false, true) => "Italic",
            (true, true) => "Bold Italic",
        };
        let full = format!("{} {subfamily}", self.family);
        let names = [
            (1_u16, self.family.to_owned()),
            (2, subfamily.to_owned()),
            (4, full),
            (6, self.postscript.to_owned()),
        ];
        let mut records = Vec::new();
        let mut strings = Vec::new();
        for (id, text) in names {
            let encoded: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
            for field in [3_u16, 1, 0x0409, id] {
                records.extend_from_slice(&field.to_be_bytes());
            }
            for field in [encoded.len(), strings.len()] {
                records.extend_from_slice(&u16::try_from(field).unwrap_or(0).to_be_bytes());
            }
            strings.extend_from_slice(&encoded);
        }
        let mut table = Vec::new();
        table.extend_from_slice(&0_u16.to_be_bytes());
        table.extend_from_slice(&4_u16.to_be_bytes());
        table.extend_from_slice(&(6_u16 + 4 * 12).to_be_bytes());
        table.extend_from_slice(&records);
        table.extend_from_slice(&strings);
        table
    }

    /// The `post` table (section 5.2.10): its header, and for version 2
    /// every glyph's name -- `.notdef` the standard order's first, the
    /// others names of their own.
    fn post(&self, characters: &[char]) -> Vec<u8> {
        let version = match self.post {
            Post::Unnamed => 0x0003_0000,
            Post::Named => 0x0002_0000,
            Post::Version(version) => version,
        };
        let mut table = Vec::new();
        table.extend_from_slice(&u32::to_be_bytes(version));
        table.extend_from_slice(&[0; 8]);
        table.extend_from_slice(&u32::from(self.monospace).to_be_bytes());
        table.extend_from_slice(&[0; 16]);
        if self.post == Post::Named {
            table.extend_from_slice(&self.glyph_count().to_be_bytes());
            table.extend_from_slice(&0_u16.to_be_bytes());
            for index in (258_u16..).take(characters.len()) {
                table.extend_from_slice(&index.to_be_bytes());
            }
            for c in characters {
                let name = glyph_name(*c);
                table.push(u8::try_from(name.len()).unwrap());
                table.extend_from_slice(name.as_bytes());
            }
        }
        table
    }
}

/// The left edge of every glyph's rectangle, and its left side bearing.
const LEFT: i16 = 50;

/// The top of every glyph's rectangle; its bottom is the baseline.
const TOP: i16 = 700;

/// The box of glyph `glyph`'s rectangle, a thousand units to the em: from
/// x 50 to `60 + 10 * glyph`, from the baseline to 700.
pub(crate) fn rectangle(glyph: u32) -> Rect {
    Rect::new(
        f64::from(LEFT),
        0.0,
        f64::from(right_edge(glyph)),
        f64::from(TOP),
    )
}

/// The left, right and top edges of glyph `glyph`'s rectangle, its
/// bottom the baseline: [`rectangle`] in whole units, as a program
/// other than this module's draws it.
pub(crate) fn rectangle_edges(glyph: u32) -> (i16, i16, i16) {
    (LEFT, right_edge(glyph), TOP)
}

/// The right edge of glyph `glyph`'s rectangle.
fn right_edge(glyph: u32) -> i16 {
    i16::try_from(60 + 10 * glyph).unwrap()
}

/// The name a face of [`Post::Named`] gives the glyph of `c`: an ASCII
/// letter or digit itself, every other character `uni` and its value.
pub(crate) fn glyph_name(c: char) -> String {
    if c.is_ascii_alphanumeric() {
        c.to_string()
    } else {
        let value = u32::from(c);
        format!("uni{value:04X}")
    }
}

/// A simple glyph (section 5.3.3) of one closed contour: the rectangle of
/// `glyph`, its four points on the curve, each coordinate a 16-bit delta.
pub(crate) fn rectangle_glyph(glyph: u32) -> Vec<u8> {
    let right = right_edge(glyph);
    let mut data = Vec::new();
    for field in [1_i16, LEFT, 0, right, TOP] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    data.extend_from_slice(&3_u16.to_be_bytes());
    data.extend_from_slice(&0_u16.to_be_bytes());
    data.extend_from_slice(&[0x01; 4]);
    for delta in [LEFT, right - LEFT, 0, LEFT - right] {
        data.extend_from_slice(&delta.to_be_bytes());
    }
    for delta in [0_i16, 0, TOP, 0] {
        data.extend_from_slice(&delta.to_be_bytes());
    }
    data
}

/// A `cmap` subtable of format 4: one segment for each of `pairs` -- a
/// code and its glyph, ascending by code -- and the closing segment.
fn format_4(pairs: &[(u32, u32)]) -> Vec<u8> {
    let segments = u16::try_from(pairs.len() + 1).unwrap();
    let power = 1_u16 << segments.ilog2();
    let mut ends = Vec::new();
    let mut starts = Vec::new();
    let mut deltas = Vec::new();
    for (code, glyph) in pairs {
        let code = u16::try_from(*code).unwrap();
        ends.push(code);
        starts.push(code);
        deltas.push(u16::try_from(glyph.wrapping_sub(u32::from(code)) & 0xFFFF).unwrap());
    }
    ends.push(0xFFFF);
    starts.push(0xFFFF);
    deltas.push(1);
    let mut table = Vec::new();
    for field in [
        4_u16,
        16 + 8 * segments,
        0,
        2 * segments,
        2 * power,
        u16::try_from(power.ilog2()).unwrap(),
        2 * segments - 2 * power,
    ] {
        table.extend_from_slice(&field.to_be_bytes());
    }
    for end in ends {
        table.extend_from_slice(&end.to_be_bytes());
    }
    table.extend_from_slice(&0_u16.to_be_bytes());
    for start in starts {
        table.extend_from_slice(&start.to_be_bytes());
    }
    for delta in deltas {
        table.extend_from_slice(&delta.to_be_bytes());
    }
    for _ in 0..segments {
        table.extend_from_slice(&0_u16.to_be_bytes());
    }
    table
}

/// A `cmap` subtable of format 12: one group for each of `pairs`.
fn format_12(pairs: &[(u32, u32)]) -> Vec<u8> {
    let count = u32::try_from(pairs.len()).unwrap();
    let mut table = Vec::new();
    table.extend_from_slice(&12_u16.to_be_bytes());
    table.extend_from_slice(&0_u16.to_be_bytes());
    table.extend_from_slice(&(16 + 12 * count).to_be_bytes());
    table.extend_from_slice(&0_u32.to_be_bytes());
    table.extend_from_slice(&count.to_be_bytes());
    for (code, glyph) in pairs {
        for field in [*code, *code, *glyph] {
            table.extend_from_slice(&field.to_be_bytes());
        }
    }
    table
}

/// A file of `faces`, each a font's tables sorted by tag: a lone font
/// (section 4.5) where `collection` is false, else a collection of
/// version 1 (section 4.6). Every table offset counts from the file's
/// start in both.
pub(crate) fn lay_out(faces: &[Vec<([u8; 4], Vec<u8>)>], collection: bool) -> Vec<u8> {
    let count = u32::try_from(faces.len()).unwrap_or(0);
    let header = if collection { 12 + 4 * faces.len() } else { 0 };
    let directories: Vec<usize> = faces.iter().map(|tables| 12 + 16 * tables.len()).collect();
    let mut place = header + directories.iter().sum::<usize>();
    let mut file = Vec::new();
    if collection {
        file.extend_from_slice(b"ttcf");
        file.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
        file.extend_from_slice(&count.to_be_bytes());
        let mut directory = header;
        for size in &directories {
            file.extend_from_slice(&u32::try_from(directory).unwrap_or(0).to_be_bytes());
            directory += size;
        }
    }
    let mut bodies = Vec::new();
    for tables in faces {
        let records = u16::try_from(tables.len()).unwrap_or(0);
        file.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
        file.extend_from_slice(&records.to_be_bytes());
        file.extend_from_slice(&[0; 6]);
        for (tag, body) in tables {
            file.extend_from_slice(tag);
            file.extend_from_slice(&0_u32.to_be_bytes());
            file.extend_from_slice(&u32::try_from(place).unwrap_or(0).to_be_bytes());
            file.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes());
            place += body.len().next_multiple_of(4);
            bodies.push(body.clone());
        }
    }
    for body in bodies {
        let padded = body.len().next_multiple_of(4);
        file.extend_from_slice(&body);
        file.resize(file.len() + padded - body.len(), 0);
    }
    file
}

/// The file of one face.
pub(crate) fn font_file(design: &Design) -> Vec<u8> {
    lay_out(&[design.tables()], false)
}

/// The file of a collection of `designs`.
pub(crate) fn collection_file(designs: &[Design]) -> Vec<u8> {
    let faces: Vec<_> = designs.iter().map(Design::tables).collect();
    lay_out(&faces, true)
}

impl Design {
    /// This face's tables as an OpenType font of CFF outlines (section
    /// 5.4): the program `cff` as its `CFF ` table in place of `glyf` and
    /// `loca`, and a `maxp` table of version 0.5 -- none where `maxp` is
    /// false, as some embedded programs have it.
    pub(crate) fn opentype_tables(&self, cff: Vec<u8>, maxp: bool) -> Vec<([u8; 4], Vec<u8>)> {
        let mut tables: Vec<([u8; 4], Vec<u8>)> = self
            .tables()
            .into_iter()
            .filter(|(tag, _)| !matches!(tag, b"glyf" | b"loca" | b"maxp"))
            .collect();
        tables.push((*b"CFF ", cff));
        if maxp {
            let mut table = 0x0000_5000_u32.to_be_bytes().to_vec();
            table.extend_from_slice(&self.glyph_count().to_be_bytes());
            tables.push((*b"maxp", table));
        }
        tables.sort_by_key(|(tag, _)| *tag);
        tables
    }

    /// The names of the face's glyphs from 1 on, [`glyph_name`] of each
    /// character: a CFF program's charset for it.
    pub(crate) fn glyph_names(&self) -> Vec<String> {
        self.sorted_characters()
            .into_iter()
            .map(glyph_name)
            .collect()
    }

    /// The `cmap` table of a (0,5) subtable of format 14 giving each of
    /// `sequences` -- a character, a variation selector and a glyph -- its
    /// glyph, beside the (3,1) subtable of the face's characters.
    pub(crate) fn cmap_with_variants(&self, sequences: &[(char, char, u32)]) -> Vec<u8> {
        let pairs: Vec<(u32, u32)> = self
            .sorted_characters()
            .iter()
            .zip(1_u32..)
            .map(|(c, glyph)| (u32::from(*c), glyph))
            .collect();
        let subtables = [
            (0_u16, 5_u16, format_14(sequences)),
            (3, 1, format_4(&pairs)),
        ];
        let mut table = Vec::new();
        table.extend_from_slice(&0_u16.to_be_bytes());
        table.extend_from_slice(&2_u16.to_be_bytes());
        let mut offset = 4 + 8 * 2_u32;
        for (platform, encoding, body) in &subtables {
            table.extend_from_slice(&platform.to_be_bytes());
            table.extend_from_slice(&encoding.to_be_bytes());
            table.extend_from_slice(&offset.to_be_bytes());
            offset += u32::try_from(body.len()).unwrap();
        }
        for (_, _, body) in &subtables {
            table.extend_from_slice(body);
        }
        table
    }
}

/// A `cmap` subtable of format 14 (section 5.2.2.14): for each selector
/// of `sequences`, ascending, the non-default variations it selects.
fn format_14(sequences: &[(char, char, u32)]) -> Vec<u8> {
    let mut selectors: Vec<u32> = sequences
        .iter()
        .map(|(_, selector, _)| u32::from(*selector))
        .collect();
    selectors.sort_unstable();
    selectors.dedup();
    let count = u32::try_from(selectors.len()).unwrap();
    let mut records = Vec::new();
    let mut mappings = Vec::new();
    let mut place = 10 + 11 * count;
    for selector in &selectors {
        let mut sequence: Vec<(u32, u32)> = sequences
            .iter()
            .filter(|(_, own, _)| u32::from(*own) == *selector)
            .map(|(c, _, glyph)| (u32::from(*c), *glyph))
            .collect();
        sequence.sort_unstable();
        records.extend_from_slice(&selector.to_be_bytes()[1..]);
        records.extend_from_slice(&0_u32.to_be_bytes());
        records.extend_from_slice(&place.to_be_bytes());
        let mut table = u32::try_from(sequence.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        for (c, glyph) in sequence {
            table.extend_from_slice(&c.to_be_bytes()[1..]);
            table.extend_from_slice(&u16::try_from(glyph).unwrap().to_be_bytes());
        }
        place += u32::try_from(table.len()).unwrap();
        mappings.extend_from_slice(&table);
    }
    let mut subtable = 14_u16.to_be_bytes().to_vec();
    subtable.extend_from_slice(&place.to_be_bytes());
    subtable.extend_from_slice(&count.to_be_bytes());
    subtable.extend_from_slice(&records);
    subtable.extend_from_slice(&mappings);
    subtable
}

/// A `GSUB` table (OpenType, the glyph substitution table) of one
/// feature `feature` under the default script, its one lookup of single
/// substitutions (type 1, format 2) giving each of `pairs`' glyphs the
/// other.
pub(crate) fn single_substitutions(feature: [u8; 4], pairs: &[(u32, u32)]) -> Vec<u8> {
    let mut pairs: Vec<(u16, u16)> = pairs
        .iter()
        .map(|(from, to)| (u16::try_from(*from).unwrap(), u16::try_from(*to).unwrap()))
        .collect();
    pairs.sort_unstable();
    let count = u16::try_from(pairs.len()).unwrap();
    // One subtable of format 2, its coverage after its substitutes.
    let mut subtable = words(&[2, 6 + 2 * count, count]);
    subtable.extend_from_slice(&words(&pairs.iter().map(|(_, to)| *to).collect::<Vec<_>>()));
    subtable.extend_from_slice(&words(&[1, count]));
    subtable.extend_from_slice(&words(
        &pairs.iter().map(|(from, _)| *from).collect::<Vec<_>>(),
    ));
    substitutions(feature, &[(1, subtable)])
}

/// A `GSUB` table of one feature `feature` asking for three lookups in
/// turn: one of alternate substitutions (type 3) of no glyph, one single
/// substitution of format 3 (24-bit glyph numbers) covering `from`, and
/// one single substitution of format 1 giving `from` the glyph `to` by
/// the delta between them.
pub(crate) fn delta_substitution_after_other_lookups(
    feature: [u8; 4],
    from: u32,
    to: u32,
) -> Vec<u8> {
    let from = u16::try_from(from).unwrap();
    let coverage = words(&[1, 1, from]);
    // Format 1, its coverage at 6, no alternate sets; an empty coverage.
    let alternates = words(&[1, 6, 0, 1, 0]);
    // Format 3: the coverage's 32-bit offset, a 24-bit delta of 0, padded
    // after the coverage to a whole word.
    let mut format_3 = words(&[3]);
    format_3.extend_from_slice(&9_u32.to_be_bytes());
    format_3.extend_from_slice(&[0, 0, 0]);
    format_3.extend_from_slice(&coverage);
    format_3.push(0);
    // Format 1: the coverage at 6, the delta modulo 65536.
    let delta = (i64::from(to) - i64::from(from)).rem_euclid(65536);
    let mut format_1 = words(&[1, 6, u16::try_from(delta).unwrap()]);
    format_1.extend_from_slice(&coverage);
    substitutions(feature, &[(3, alternates), (1, format_3), (1, format_1)])
}

/// The bytes of `values`, each big-endian.
fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|word| word.to_be_bytes()).collect()
}

/// A `GSUB` table of version 1.0 whose one feature `feature`, under the
/// default script's default language system, asks for each of `lookups`
/// -- a lookup type and its one subtable -- in turn.
fn substitutions(feature: [u8; 4], lookups: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let count = u16::try_from(lookups.len()).unwrap();
    // The script list: `DFLT`, its default language system asking for
    // feature 0 alone.
    let mut scripts = words(&[1]);
    scripts.extend_from_slice(b"DFLT");
    scripts.extend_from_slice(&words(&[8, 4, 0, 0, 0xFFFF, 1, 0]));
    // The feature list: `feature`, asking for every lookup.
    let mut features = words(&[1]);
    features.extend_from_slice(&feature);
    features.extend_from_slice(&words(&[8, 0, count]));
    features.extend_from_slice(&words(&(0..count).collect::<Vec<_>>()));
    // The lookup list: each lookup of one subtable, right after it.
    let mut list = words(&[count]);
    let mut bodies = Vec::new();
    let mut place = 2 + 2 * count;
    for (kind, subtable) in lookups {
        list.extend_from_slice(&words(&[place]));
        let mut lookup = words(&[*kind, 0, 1, 8]);
        lookup.extend_from_slice(subtable);
        place += u16::try_from(lookup.len()).unwrap();
        bodies.extend_from_slice(&lookup);
    }
    list.extend_from_slice(&bodies);
    let script_list = 10_u16;
    let feature_list = script_list + u16::try_from(scripts.len()).unwrap();
    let lookup_list = feature_list + u16::try_from(features.len()).unwrap();
    let mut table = words(&[1, 0, script_list, feature_list, lookup_list]);
    table.extend_from_slice(&scripts);
    table.extend_from_slice(&features);
    table.extend_from_slice(&list);
    table
}

/// The `glyf` and `loca` tables (sections 5.3.3 and 5.3.2) of `glyphs`,
/// each glyph's data in turn, its long offsets ascending.
pub(crate) fn glyf_and_loca(glyphs: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let mut glyf = Vec::new();
    let mut loca = Vec::new();
    for glyph in glyphs {
        loca.extend_from_slice(&u32::try_from(glyf.len()).unwrap().to_be_bytes());
        glyf.extend_from_slice(glyph);
    }
    loca.extend_from_slice(&u32::try_from(glyf.len()).unwrap().to_be_bytes());
    (glyf, loca)
}

/// The file of `design` with `tables` in place of its own of their tags,
/// or beside them.
pub(crate) fn font_file_with(design: &Design, tables: Vec<([u8; 4], Vec<u8>)>) -> Vec<u8> {
    let mut own = design.tables();
    for (tag, body) in tables {
        own.retain(|(kept, _)| *kept != tag);
        own.push((tag, body));
    }
    own.sort_by_key(|(tag, _)| *tag);
    lay_out(&[own], false)
}

/// The file of an OpenType font of CFF outlines: `tables`, its version
/// `OTTO` (section 4.5).
pub(crate) fn opentype_file(tables: Vec<([u8; 4], Vec<u8>)>) -> Vec<u8> {
    let mut file = lay_out(&[tables], false);
    file[..4].copy_from_slice(b"OTTO");
    file
}
