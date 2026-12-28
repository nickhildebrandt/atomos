// SPDX-License-Identifier: Apache-2.0

//! The hostile files of the PDF engine's bounds (the printdrawing
//! addendum to roadmap M22.192): one generator of the classes a reader of
//! PDF must end on, bounded, with a finding -- never a hang, a crash or
//! memory without end. Each [`Hostile`] class is a whole file of one
//! page, written here from its parameters rather than kept as bytes, so
//! that a class is read in its source and a size is a number.
//!
//! The interpreter's tests (`atomos-pdf-interpret`'s `tests/hostile.rs`)
//! hold each class to its finding and to its budget, and the measurement
//! record of the interpreter's first figures takes its time and its peak
//! of memory from them; the corpus's no-panic gate reads the same files.
//!
//! ```
//! use atomos_pdf_lab::hostile::{Hostile, file};
//!
//! let bytes = file(Hostile::InlineImageWithoutEnd);
//! assert!(bytes.starts_with(b"%PDF-1.7"));
//! assert!(bytes.windows(2).any(|window| window == b"ID"));
//! ```

use std::fmt::Write as _;

/// A class of hostile file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hostile {
    /// Two forms that draw each other, and a pattern whose cell paints
    /// with itself: content without end where it is followed.
    Cycle,
    /// A million `q` before their `Q`s: a stack of saved states a reader
    /// grows without bound unless it holds them of a budget.
    SavedStates,
    /// Forms nested as deep as the interpreter draws: forty.
    FormsAtForty,
    /// Forms nested one deeper than the interpreter draws: forty-one.
    FormsPastForty,
    /// An operand of arrays nested a hundred thousand deep.
    DeepArrays,
    /// A page of 14,400 points a side at a `/UserUnit` of 75,000 -- its
    /// side some 380 km --, filled with a tiling pattern of a point's
    /// step and an image that states a million pixels a side.
    GiantPage,
    /// A content stream deflated twice, of some 50 kilobytes, that
    /// inflates to a gibibyte of white space.
    DecompressionBomb,
    /// An inline image whose data no `EI` ends.
    InlineImageWithoutEnd,
    /// A form whose resources name itself, drawing itself directly.
    FormDrawingItself,
    /// A marked-content property list of dictionaries nested a hundred
    /// thousand deep.
    DeepDictionaries,
    /// An image whose header states 2^31 pixels over four bytes of data.
    HugeImageHeader,
    /// A content stream behind ten thousand filters, each decoding what
    /// the one before it left.
    ChainedFilters,
    /// A page tree whose node is its own kid, beside the page.
    PageTreeCycle,
    /// Resources whose every category is the resources themselves, named
    /// as a form, a graphics state and a colour space.
    ResourcesLoop,
    /// An operand of arrays nested as deep as the syntax reads:
    /// [`NESTING`].
    ArraysAtNesting,
    /// An operand of arrays nested one deeper than the syntax reads.
    ArraysPastNesting,
    /// A marked-content property list of dictionaries nested [`NESTING`]
    /// deep.
    DictionariesAtNesting,
    /// A property list of dictionaries nested one deeper.
    DictionariesPastNesting,
    /// A tiling pattern whose cells on the page are as many as the
    /// interpreter repeats: [`MOST_CELLS_SIDE`] squared.
    PatternCellsAtBound,
    /// A tiling pattern of one more cell a side.
    PatternCellsPastBound,
}

impl Hostile {
    /// Every class.
    pub const ALL: [Self; 20] = [
        Self::Cycle,
        Self::SavedStates,
        Self::FormsAtForty,
        Self::FormsPastForty,
        Self::DeepArrays,
        Self::GiantPage,
        Self::DecompressionBomb,
        Self::InlineImageWithoutEnd,
        Self::FormDrawingItself,
        Self::DeepDictionaries,
        Self::HugeImageHeader,
        Self::ChainedFilters,
        Self::PageTreeCycle,
        Self::ResourcesLoop,
        Self::ArraysAtNesting,
        Self::ArraysPastNesting,
        Self::DictionariesAtNesting,
        Self::DictionariesPastNesting,
        Self::PatternCellsAtBound,
        Self::PatternCellsPastBound,
    ];

    /// The class in a word or two, as a report names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Cycle => "cycle",
            Self::SavedStates => "saved-states",
            Self::FormsAtForty => "forms-at-forty",
            Self::FormsPastForty => "forms-past-forty",
            Self::DeepArrays => "deep-arrays",
            Self::GiantPage => "giant-page",
            Self::DecompressionBomb => "decompression-bomb",
            Self::InlineImageWithoutEnd => "inline-image-without-end",
            Self::FormDrawingItself => "form-drawing-itself",
            Self::DeepDictionaries => "deep-dictionaries",
            Self::HugeImageHeader => "huge-image-header",
            Self::ChainedFilters => "chained-filters",
            Self::PageTreeCycle => "page-tree-cycle",
            Self::ResourcesLoop => "resources-loop",
            Self::ArraysAtNesting => "arrays-at-nesting",
            Self::ArraysPastNesting => "arrays-past-nesting",
            Self::DictionariesAtNesting => "dictionaries-at-nesting",
            Self::DictionariesPastNesting => "dictionaries-past-nesting",
            Self::PatternCellsAtBound => "pattern-cells-at-bound",
            Self::PatternCellsPastBound => "pattern-cells-past-bound",
        }
    }
}

/// How many `q` [`Hostile::SavedStates`] writes before its `Q`s.
pub const SAVED_STATES: usize = 1_000_000;

/// How deep [`Hostile::DeepArrays`] nests its arrays.
pub const ARRAY_DEPTH: usize = 100_000;

/// How deep [`Hostile::DeepDictionaries`] nests its dictionaries.
pub const DICTIONARY_DEPTH: usize = 100_000;

/// How deep the syntax reads nested arrays and dictionaries
/// (`atomos-pdf-syntax`'s `Limits::DEFAULT`), which the interpreter's tests
/// hold this to.
pub const NESTING: usize = 64;

/// The cells a side of the page's box at the interpreter's bound on a
/// tiling pattern's cells (its `MOST_CELLS`, 2^22, this squared).
pub const MOST_CELLS_SIDE: u32 = 2048;

/// How many filters [`Hostile::ChainedFilters`]' content stream names.
pub const CHAINED_FILTERS: usize = 10_000;

/// The bytes [`Hostile::DecompressionBomb`]'s content inflates to.
pub const BOMB_BYTES: u64 = 1 << 30;

/// The file of `class`.
#[must_use]
pub fn file(class: Hostile) -> Vec<u8> {
    match class {
        Hostile::Cycle => cycle(),
        Hostile::SavedStates => {
            let mut content = b"q\n".repeat(SAVED_STATES);
            content.extend_from_slice(b"0 0 10 10 re f\n");
            content.extend_from_slice(&b"Q\n".repeat(SAVED_STATES));
            Document::page(&content, "", "").finish()
        }
        Hostile::FormsAtForty => forms(40),
        Hostile::FormsPastForty => forms(41),
        Hostile::DeepArrays => {
            let mut content = b"BT /F 1 Tf ".to_vec();
            content.extend_from_slice(&b"[".repeat(ARRAY_DEPTH));
            content.extend_from_slice(&b"]".repeat(ARRAY_DEPTH));
            content.extend_from_slice(b" TJ ET 0 0 10 10 re f");
            Document::page(&content, "", "").finish()
        }
        Hostile::GiantPage => giant(),
        Hostile::DecompressionBomb => {
            let inner = deflated(b" ", BOMB_BYTES);
            let outer = deflated_again(&inner.bytes, inner.aligned);
            let mut document = Document::page(b"", "", "");
            document.content_filter = Some(outer);
            document.finish()
        }
        Hostile::InlineImageWithoutEnd => {
            let mut content = b"q 10 0 0 10 0 0 cm BI /W 100 /H 100 /CS /G /BPC 8 ID ".to_vec();
            content.extend(std::iter::repeat_n(0x41, 4096));
            Document::page(&content, "", "").finish()
        }
        Hostile::FormDrawingItself => {
            let mut document = Document::page(b"/X Do", "/XObject << /X 5 0 R >>", "");
            document.stream(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
                 /Resources << /XObject << /X 5 0 R >> >>",
                b"0 0 1 1 re f /X Do",
            );
            document.finish()
        }
        Hostile::DeepDictionaries => {
            let mut content = b"/Span ".to_vec();
            content.extend_from_slice(&b"<< /A ".repeat(DICTIONARY_DEPTH));
            content.extend_from_slice(b"1");
            content.extend_from_slice(&b" >>".repeat(DICTIONARY_DEPTH));
            content.extend_from_slice(b" BDC 0 0 10 10 re f EMC");
            Document::page(&content, "", "").finish()
        }
        Hostile::HugeImageHeader => {
            let mut document = Document::page(
                b"q 100 0 0 100 0 0 cm /I Do Q",
                "/XObject << /I 5 0 R >>",
                "",
            );
            document.stream(
                "/Type /XObject /Subtype /Image /Width 65536 /Height 32768 \
                 /ColorSpace /DeviceGray /BitsPerComponent 8",
                b"\x80\x80\x80\x80",
            );
            document.finish()
        }
        Hostile::PageTreeCycle => {
            let mut document = Document::page(b"0 0 10 10 re f", "", "");
            "2 0 R 3 0 R".clone_into(&mut document.kids);
            document.finish()
        }
        Hostile::ResourcesLoop => {
            let mut document = Document::page(b"/G gs /C cs /X Do 0 0 10 10 re f", "", "");
            document.resources_object = true;
            document.object(
                b"<< /XObject 5 0 R /ExtGState 5 0 R /ColorSpace 5 0 R \
                  /X 5 0 R /G 5 0 R /C 5 0 R >>",
            );
            document.finish()
        }
        Hostile::ArraysAtNesting => nested_arrays(NESTING),
        Hostile::ArraysPastNesting => nested_arrays(NESTING + 1),
        Hostile::DictionariesAtNesting => nested_dictionaries(NESTING),
        Hostile::DictionariesPastNesting => nested_dictionaries(NESTING + 1),
        Hostile::PatternCellsAtBound => cells(MOST_CELLS_SIDE),
        Hostile::PatternCellsPastBound => cells(MOST_CELLS_SIDE + 1),
        Hostile::ChainedFilters => {
            let mut document = Document::page(b"", "", "");
            document.content_filters = Some(("/AHx ".repeat(CHAINED_FILTERS), b">".to_vec()));
            document.finish()
        }
    }
}

/// A `TJ` whose operand is arrays nested `depth` deep.
fn nested_arrays(depth: usize) -> Vec<u8> {
    let mut content = b"BT /F 1 Tf ".to_vec();
    content.extend_from_slice(&b"[".repeat(depth));
    content.extend_from_slice(&b"]".repeat(depth));
    content.extend_from_slice(b" TJ ET 0 0 10 10 re f");
    Document::page(&content, "", "").finish()
}

/// A `BDC` whose property list is dictionaries nested `depth` deep.
fn nested_dictionaries(depth: usize) -> Vec<u8> {
    let mut content = b"/Span ".to_vec();
    content.extend_from_slice(&b"<< /A ".repeat(depth));
    content.extend_from_slice(b"1");
    content.extend_from_slice(&b" >>".repeat(depth));
    content.extend_from_slice(b" BDC 0 0 10 10 re f EMC");
    Document::page(&content, "", "").finish()
}

/// The page's box filled with a tiling pattern of `side` cells a side:
/// its step the box's 200 points over `side`.
fn cells(side: u32) -> Vec<u8> {
    let mut document = Document::page(
        b"/Pattern cs /P scn 0 0 200 200 re f",
        "/Pattern << /P 5 0 R >>",
        "",
    );
    let step = 200.0 / f64::from(side);
    document.stream(
        &format!(
            "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 {step} {step}] \
             /XStep {step} /YStep {step}"
        ),
        b"0 0 1 1 re f",
    );
    document.finish()
}

/// Forms `/X` nested `depth` deep, each drawing the next.
fn forms(depth: u32) -> Vec<u8> {
    let mut document = Document::page(b"/X Do", "/XObject << /X 5 0 R >>", "");
    for level in 0..depth {
        let next = 5 + level + 1;
        // The innermost draws a square and no form.
        let (resources, content): (String, &[u8]) = if level + 1 < depth {
            (
                format!("/Resources << /XObject << /X {next} 0 R >> >>"),
                b"0 0 1 1 re f /X Do",
            )
        } else {
            (String::new(), b"0 0 1 1 re f")
        };
        document.stream(
            &format!("/Type /XObject /Subtype /Form /BBox [0 0 100 100] {resources}"),
            content,
        );
    }
    document.finish()
}

/// Two forms that draw each other, and a pattern that paints with itself.
fn cycle() -> Vec<u8> {
    let mut document = Document::page(
        b"/A Do /Pattern cs /P scn 0 0 50 50 re f",
        "/XObject << /A 5 0 R >> /Pattern << /P 7 0 R >>",
        "",
    );
    document.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
         /Resources << /XObject << /B 6 0 R >> >>",
        b"0 0 1 1 re f /B Do",
    );
    document.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
         /Resources << /XObject << /A 5 0 R >> >>",
        b"1 1 1 1 re f /A Do",
    );
    document.stream(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
         /Resources << /Pattern << /P 7 0 R >> >>",
        b"/Pattern cs /P scn 0 0 5 5 re f",
    );
    document.finish()
}

/// A page of 14,400 points a side at a `/UserUnit` of 75,000, filled with
/// a pattern of a point's step and an image a million pixels a side.
fn giant() -> Vec<u8> {
    let mut document = Document::page(
        b"/Pattern cs /P scn 0 0 14400 14400 re f q 14400 0 0 14400 0 0 cm /I Do Q",
        "/Pattern << /P 5 0 R >> /XObject << /I 6 0 R >>",
        "/UserUnit 75000",
    );
    document.media = 14_400;
    document.stream(
        "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 1 1] /XStep 1 /YStep 1",
        b"0 0 0.5 0.5 re f",
    );
    document.stream(
        "/Type /XObject /Subtype /Image /Width 1000000 /Height 1000000 \
         /ColorSpace /DeviceGray /BitsPerComponent 8",
        b"\x80\x80\x80\x80",
    );
    document.finish()
}

/// A one-page document: the catalogue (1), the page tree (2), the page
/// (3), its content (4) and the objects from 5 on.
struct Document {
    content: Vec<u8>,
    /// Deflated content data, written with `/Filter [/FlateDecode
    /// /FlateDecode]` in place of `content`.
    content_filter: Option<Vec<u8>>,
    /// Filter names and data written in place of `content`, with
    /// `/Filter [names]`.
    content_filters: Option<(String, Vec<u8>)>,
    /// The page tree's kids: the page alone, but where a class says.
    kids: String,
    /// Whether the page's resources are object 5, written by the class,
    /// rather than written in the page.
    resources_object: bool,
    resources: String,
    page: String,
    media: u32,
    objects: Vec<Vec<u8>>,
}

impl Document {
    /// A page of `content`, its resources' entries `resources` and its
    /// dictionary's further entries `page`.
    fn page(content: &[u8], resources: &str, page: &str) -> Self {
        Self {
            content: content.to_vec(),
            content_filter: None,
            content_filters: None,
            kids: "3 0 R".to_owned(),
            resources_object: false,
            resources: resources.to_owned(),
            page: page.to_owned(),
            media: 200,
            objects: Vec::new(),
        }
    }

    /// Adds the object `body`.
    fn object(&mut self, body: &[u8]) {
        self.objects.push(body.to_vec());
    }

    /// Adds a stream object of `dictionary`'s entries and `data`.
    fn stream(&mut self, dictionary: &str, data: &[u8]) {
        self.objects.push(stream(dictionary, data));
    }

    /// The file's bytes.
    fn finish(self) -> Vec<u8> {
        let content = match (&self.content_filter, &self.content_filters) {
            (Some(data), _) => stream("/Filter [/FlateDecode /FlateDecode]", data),
            (None, Some((names, data))) => stream(&format!("/Filter [{names}]"), data),
            (None, None) => stream("", &self.content),
        };
        let mut bodies = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            format!("<< /Type /Pages /Kids [{}] /Count 1 >>", self.kids).into_bytes(),
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {media} {media}] /Contents 4 0 R \
                 /Resources {resources} {} >>",
                self.page,
                media = self.media,
                resources = if self.resources_object {
                    "5 0 R".to_owned()
                } else {
                    format!(
                        "<< /Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> \
                         {} >>",
                        self.resources
                    )
                },
            )
            .into_bytes(),
            content,
        ];
        bodies.extend(self.objects);
        let mut file = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::with_capacity(bodies.len());
        for (index, body) in bodies.iter().enumerate() {
            offsets.push(file.len());
            file.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
            file.extend_from_slice(body);
            file.extend_from_slice(b"\nendobj\n");
        }
        let start = file.len();
        let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", bodies.len() + 1);
        for offset in offsets {
            let _ = writeln!(table, "{offset:010} 00000 n ");
        }
        let _ = write!(
            table,
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n",
            bodies.len() + 1
        );
        file.extend_from_slice(table.as_bytes());
        file
    }
}

/// A stream object of `dictionary`'s entries and `data`.
fn stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    let mut body = format!("<< {dictionary} /Length {} >>\nstream\n", data.len()).into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(b"\nendstream");
    body
}

/// A zlib stream (RFC 1950) and where its bytes first stand at a byte's
/// start after a copy: from there on, its copies' bits repeat every
/// [`PERIOD`] bytes.
struct Deflated {
    bytes: Vec<u8>,
    aligned: usize,
}

/// The bytes after which a deflated run's copies of 13 bits repeat.
const PERIOD: usize = 13;

/// `period` repeated to at least `length` bytes, deflated (RFC 1951) in
/// one block of the fixed codes: `period` as literals once, then copies
/// of 258 bytes at its distance, each of 13 bits or fewer -- the most one
/// copy of deflate inflates to.
fn deflated(period: &[u8], length: u64) -> Deflated {
    let mut bits = Bits::start();
    for &byte in period {
        literal(&mut bits, byte);
    }
    let distance = period.len().max(1);
    let mut written = period.len() as u64;
    let mut aligned = None;
    while written < length {
        copy(&mut bits, distance);
        written += 258;
        if aligned.is_none() && bits.used == 0 {
            aligned = Some(bits.bytes.len());
        }
    }
    Deflated {
        aligned: aligned.unwrap_or(2),
        bytes: bits.end(),
    }
}

/// `data` deflated again: its bytes as literals up to the end of the
/// first [`PERIOD`] after `aligned`, then copies of 258 bytes at the
/// period's distance while the bytes repeat, and the rest as literals.
fn deflated_again(data: &[u8], aligned: usize) -> Vec<u8> {
    let start = (aligned + PERIOD).min(data.len());
    let mut repeats = start;
    while data
        .get(repeats)
        .is_some_and(|byte| data.get(repeats - PERIOD) == Some(byte))
    {
        repeats += 1;
    }
    let mut bits = Bits::start();
    for &byte in data.get(..start).unwrap_or_default() {
        literal(&mut bits, byte);
    }
    let mut written = start;
    while written + 258 <= repeats {
        copy(&mut bits, PERIOD);
        written += 258;
    }
    for &byte in data.get(written..).unwrap_or_default() {
        literal(&mut bits, byte);
    }
    bits.end()
}

/// Writes `byte` as a literal of the fixed codes (RFC 1951 3.2.6).
fn literal(bits: &mut Bits, byte: u8) {
    if byte < 144 {
        bits.write_reversed(0x30 + u32::from(byte), 8);
    } else {
        bits.write_reversed(0x190 + u32::from(byte) - 144, 9);
    }
}

/// Writes a copy of 258 bytes at `distance`, 1 to 32,768, in the fixed
/// codes: length code 285, then the distance's code and extra bits.
fn copy(bits: &mut Bits, distance: usize) {
    // Code 285 is in 280 to 287, whose codes are 11000000 on.
    bits.write_reversed(0xc0 + (285 - 280), 8);
    let distance = u32::try_from(distance.clamp(1, 32_768)).unwrap_or(1);
    let (code, extra, base) = distance_code(distance);
    bits.write_reversed(code, 5);
    bits.write(distance - base, extra);
}

/// The code of `distance`, its extra bits and the base it adds to (RFC
/// 1951 3.2.5).
fn distance_code(distance: u32) -> (u32, u32, u32) {
    if distance <= 4 {
        return (distance - 1, 0, distance);
    }
    let shifted = distance - 1;
    let extra = shifted.ilog2() - 1;
    let second = (shifted >> extra) & 1;
    let code = 2 * extra + 2 + second;
    let base = ((2 + second) << extra) + 1;
    (code, extra, base)
}

/// Bits written from the least significant of each byte, as deflate packs
/// them.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    current: u8,
    used: u32,
}

impl Bits {
    /// A zlib stream begun: its header -- deflate, a window of 32 KiB, no
    /// dictionary -- and the header of its one, last block, of the fixed
    /// codes.
    fn start() -> Self {
        let mut bits = Self::default();
        bits.bytes.extend_from_slice(&[0x78, 0x01]);
        bits.write(1, 1);
        bits.write(1, 2);
        bits
    }

    /// The stream ended: the block's end code, the last byte's unused
    /// bits nought, and an Adler-32 of nought, which a PDF reader does not
    /// check as it inflates raw.
    fn end(mut self) -> Vec<u8> {
        self.write(0, 7);
        let mut bytes = self.finish();
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes
    }

    /// Writes the `count` low bits of `value`, the least first.
    fn write(&mut self, value: u32, count: u32) {
        for index in 0..count {
            let bit = u8::from((value >> index) & 1 == 1);
            self.current |= bit << self.used;
            self.used += 1;
            if self.used == 8 {
                self.bytes.push(self.current);
                self.current = 0;
                self.used = 0;
            }
        }
    }

    /// Writes a Huffman code of `count` bits, the most significant first.
    fn write_reversed(&mut self, code: u32, count: u32) {
        for index in (0..count).rev() {
            self.write((code >> index) & 1, 1);
        }
    }

    /// The bytes, the last one's unused bits nought.
    fn finish(mut self) -> Vec<u8> {
        if self.used > 0 {
            self.bytes.push(self.current);
        }
        self.bytes
    }
}
