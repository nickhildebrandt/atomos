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
    /// A simple font whose embedded Type 1 program's `/FontMatrix` holds
    /// 32.768, which 16.16 fixed point cannot hold at the thousand times
    /// the program's reader reads it at (attack-r30's file of 1,520 bytes,
    /// finding F1), beside a standard font's text and a filled square.
    Type1MatrixPastFixed,
    /// A composite font whose embedded CID-keyed Type 1 program states
    /// [`CID_COUNT`] CIDs over a map of one byte a CID, deflated: room for
    /// every CID reserved before any is read, some two gigabytes (finding
    /// F13).
    CidCountPastBound,
    /// A composite font whose TrueType program draws a composite of
    /// [`RECORDS`] records of a glyph of no outline, named by a composite
    /// of 2,048 records of it: every record read at every drawing (finding
    /// F12).
    CompositeRecordsPastBound,
    /// A composite font whose TrueType composite names its component in
    /// three bytes (flag 0x2000), a glyph whose contours' ends do not
    /// increase (finding F14).
    ComponentOf24Bits,
    /// A composite font whose TrueType program's family FreeType names
    /// hint-reliant (`DLC` behind a subset's tag), with programs in `fpgm`
    /// and `prep` (finding F15).
    HintReliantProgram,
}

impl Hostile {
    /// Every class.
    pub const ALL: [Self; 25] = [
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
        Self::Type1MatrixPastFixed,
        Self::CidCountPastBound,
        Self::CompositeRecordsPastBound,
        Self::ComponentOf24Bits,
        Self::HintReliantProgram,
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
            Self::Type1MatrixPastFixed => "type1-matrix-past-fixed",
            Self::CidCountPastBound => "cid-count-past-bound",
            Self::CompositeRecordsPastBound => "composite-records-past-bound",
            Self::ComponentOf24Bits => "component-of-24-bits",
            Self::HintReliantProgram => "hint-reliant-program",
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

/// The CIDs [`Hostile::CidCountPastBound`]'s program states: 2^26, its map
/// of one byte a CID 64 MiB.
pub const CID_COUNT: u64 = 1 << 26;

/// The records of [`Hostile::CompositeRecordsPastBound`]'s inner
/// composite.
pub const RECORDS: usize = 100_000;

/// The content every font class draws: a filled square, a code of its
/// font `/G`, and a letter of the standard font `/F` -- the page's other
/// content, which a refused or empty glyph leaves drawn.
pub const FONT_PAGE: &[u8] = b"0 0 1 rg 10 10 50 50 re f BT /G 12 Tf 10 100 Td <0001> Tj ET \
    BT /F 12 Tf 10 150 Td (B) Tj ET";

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
        Hostile::Type1MatrixPastFixed => type1_matrix(),
        Hostile::CidCountPastBound => cid_count(),
        Hostile::CompositeRecordsPastBound
        | Hostile::ComponentOf24Bits
        | Hostile::HintReliantProgram => true_type_class(class),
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

/// A page of [`FONT_PAGE`] whose `/G` is a simple Type 1 font embedding a
/// program whose `/FontMatrix` is `[32.768 0 0 0.001 0 0]`: the attack's
/// program, its code `<0001>` none of its glyphs.
fn type1_matrix() -> Vec<u8> {
    let clear = b"%!PS-AdobeFont-1.0: X 001.000\n12 dict begin\n/FontName /X def\n\
        /FontType 1 def\n/FontMatrix [32.768 0 0 0.001 0 0] readonly def\n\
        /FontBBox {0 0 1000 1000} readonly def\n/Encoding StandardEncoding def\n\
        currentdict end\ncurrentfile eexec\n";
    // A private dictionary of one glyph, `.notdef`, of `0 500 hsbw
    // endchar` (Adobe Type 1 Font Format, chapters 5 and 6), its
    // charstring unencrypted (`lenIV -1`).
    let mut private = b"\0\0\0\0dup /Private 8 dict dup begin\n\
        /RD{string currentfile exch readstring pop}executeonly def\n\
        /ND{noaccess def}executeonly def\n/NP{noaccess put}executeonly def\n\
        /lenIV -1 def\n/Subrs 0 array ND\n2 index /CharStrings 1 dict dup begin\n\
        /.notdef 5 RD "
        .to_vec();
    private.extend_from_slice(&[0x8B, 0xF8, 0x88, 0x0D, 0x0E]);
    private.extend_from_slice(
        b" ND\nend\nend\nreadonly put\nnoaccess put\n\
          dup /FontName get exch definefont pop\nmark currentfile closefile\n",
    );
    let secret = eexec(&private);
    let mut program = clear.to_vec();
    program.extend_from_slice(&secret);
    let mut document = Document::page(FONT_PAGE, "", "");
    "/G 5 0 R".clone_into(&mut document.fonts);
    document.object(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /X /FirstChar 0 /LastChar 1 \
          /Widths [500 500] /FontDescriptor 6 0 R >>",
    );
    document.object(
        b"<< /Type /FontDescriptor /FontName /X /Flags 32 /FontBBox [0 0 1000 1000] \
          /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 \
          /FontFile 7 0 R >>",
    );
    document.stream(
        &format!(
            "/Length1 {} /Length2 {} /Length3 0",
            clear.len(),
            secret.len()
        ),
        &program,
    );
    document.finish()
}

/// `plain` enciphered as `eexec` enciphers a Type 1 program's private part
/// (Adobe Type 1 Font Format, section 7.2: the key 55665).
fn eexec(plain: &[u8]) -> Vec<u8> {
    let mut key: u16 = 55_665;
    plain
        .iter()
        .map(|&byte| {
            let cipher = byte ^ key.to_be_bytes()[0];
            key = u16::from(cipher)
                .wrapping_add(key)
                .wrapping_mul(52_845)
                .wrapping_add(22_719);
            cipher
        })
        .collect()
}

/// A page of [`FONT_PAGE`] whose `/G` is a composite font of a CID-keyed
/// Type 1 program (Adobe Technical Note 5014) of [`CID_COUNT`] CIDs, its
/// map of one byte a CID, each naming no data, deflated.
fn cid_count() -> Vec<u8> {
    let clear = format!(
        "%!PS-Adobe-3.0 Resource-CIDFont\n/CIDInit /ProcSet findresource begin\n\
         20 dict begin\n/CIDFontName /X def\n/CIDFontType 0 def\n\
         /FontBBox [0 0 1000 1000] def\n/CIDMapOffset 0 def\n/FDBytes 0 def\n\
         /GDBytes 1 def\n/CIDCount {CID_COUNT} def\n/FDArray 1 array\ndup 0\n\
         %ADOBeginFontDict\n14 dict begin /FontName /X-0 def /FontType 1 def \
         /FontMatrix [0.001 0 0 0.001 0 0] def /Private 4 dict dup begin \
         /lenIV -1 def end def currentdict end\n%ADOEndFontDict\nput\ndef\n\
         CIDFontName currentdict end /CIDFont defineresource pop\nend\n\
         (Binary) {} StartData ",
        CID_COUNT + 1
    );
    let program = deflated_after(clear.as_bytes(), 0, CID_COUNT + 1);
    let mut document = Document::page(FONT_PAGE, "", "");
    "/G 5 0 R".clone_into(&mut document.fonts);
    document.object(
        b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H \
          /DescendantFonts [6 0 R] >>",
    );
    document.object(
        b"<< /Type /Font /Subtype /CIDFontType0 /BaseFont /X \
          /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
          /FontDescriptor 7 0 R /DW 500 >>",
    );
    document.object(
        b"<< /Type /FontDescriptor /FontName /X /Flags 4 /FontBBox [0 0 1000 1000] \
          /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 \
          /FontFile 8 0 R >>",
    );
    document.stream("/Filter /FlateDecode", &program);
    document.finish()
}

/// The file of a class whose font is a TrueType program: its glyphs, the
/// code `<0001>` drawing glyph 1, and its family.
fn true_type_class(class: Hostile) -> Vec<u8> {
    match class {
        Hostile::CompositeRecordsPastBound => {
            let inner = composite_glyph(&vec![(0, false); RECORDS]);
            let outer = composite_glyph(&[(2, false); 2048]);
            true_type_font(&[Vec::new(), outer, inner], "Records")
        }
        Hostile::ComponentOf24Bits => {
            // Two contours whose last points do not increase.
            let mut broken = 2_i16.to_be_bytes().to_vec();
            broken.extend_from_slice(&[0, 0, 0, 0, 0, 100, 0, 100, 0, 2, 0, 2, 0, 0]);
            broken.extend_from_slice(&[0x31; 3]);
            let composite = composite_glyph(&[(2, true)]);
            true_type_font(&[Vec::new(), composite, broken], "Wide")
        }
        _ => true_type_font(&[Vec::new(), square_glyph()], "ABCDEF+DLCx"),
    }
}

/// A page of [`FONT_PAGE`] whose `/G` is a composite font of a TrueType
/// program of `glyphs`, its CIDs its glyphs (`/Identity`), the program's
/// family `family`.
fn true_type_font(glyphs: &[Vec<u8>], family: &str) -> Vec<u8> {
    let program = true_type(glyphs, family);
    let mut document = Document::page(FONT_PAGE, "", "");
    "/G 5 0 R".clone_into(&mut document.fonts);
    document.object(
        b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H \
          /DescendantFonts [6 0 R] >>",
    );
    document.object(
        b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /X \
          /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
          /FontDescriptor 7 0 R /DW 500 /CIDToGIDMap /Identity >>",
    );
    document.object(
        b"<< /Type /FontDescriptor /FontName /X /Flags 4 /FontBBox [0 0 1000 1000] \
          /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 \
          /FontFile2 8 0 R >>",
    );
    document.stream("", &program);
    document.finish()
}

/// A TrueType program (ISO/IEC 14496-22) of `glyphs`, a thousand units to
/// the em, its long `loca` and its family `family` in a `name` table, with
/// `fpgm` and `prep` programs of one instruction each that an unhinted
/// drawing never runs.
fn true_type(glyphs: &[Vec<u8>], family: &str) -> Vec<u8> {
    let mut glyf = Vec::new();
    let mut loca = Vec::new();
    for glyph in glyphs {
        loca.extend_from_slice(&u32::try_from(glyf.len()).unwrap_or(u32::MAX).to_be_bytes());
        glyf.extend_from_slice(glyph);
        glyf.resize(glyf.len().next_multiple_of(4), 0);
    }
    loca.extend_from_slice(&u32::try_from(glyf.len()).unwrap_or(u32::MAX).to_be_bytes());
    let mut head = vec![0; 54];
    head[..4].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
    head[12..16].copy_from_slice(&0x5F0F_3CF5_u32.to_be_bytes());
    head[18..20].copy_from_slice(&1000_u16.to_be_bytes());
    head[50..52].copy_from_slice(&1_u16.to_be_bytes());
    let mut maxp = 0x0000_5000_u32.to_be_bytes().to_vec();
    maxp.extend_from_slice(
        &u16::try_from(glyphs.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    let mut name = Vec::new();
    // One record: the family (1), on the Macintosh platform in Roman,
    // English.
    for field in [0_u16, 1, 18, 1, 0, 0, 1] {
        name.extend_from_slice(&field.to_be_bytes());
    }
    name.extend_from_slice(&u16::try_from(family.len()).unwrap_or(0).to_be_bytes());
    name.extend_from_slice(&0_u16.to_be_bytes());
    name.extend_from_slice(family.as_bytes());
    // PUSHB[0] 0, POP.
    let instructions = vec![0xB0, 0, 0x21];
    let tables: [(&[u8; 4], Vec<u8>); 7] = [
        (b"fpgm", instructions.clone()),
        (b"glyf", glyf),
        (b"head", head),
        (b"loca", loca),
        (b"maxp", maxp),
        (b"name", name),
        (b"prep", instructions),
    ];
    let mut file = 0x0001_0000_u32.to_be_bytes().to_vec();
    file.extend_from_slice(&7_u16.to_be_bytes());
    file.extend_from_slice(&[0, 64, 0, 2, 0, 48]);
    let mut offset = 12 + 16 * tables.len();
    for (tag, table) in &tables {
        file.extend_from_slice(*tag);
        file.extend_from_slice(&[0; 4]);
        file.extend_from_slice(&u32::try_from(offset).unwrap_or(u32::MAX).to_be_bytes());
        file.extend_from_slice(&u32::try_from(table.len()).unwrap_or(u32::MAX).to_be_bytes());
        offset += table.len().next_multiple_of(4);
    }
    for (_, table) in &tables {
        file.extend_from_slice(table);
        file.resize(file.len().next_multiple_of(4), 0);
    }
    file
}

/// A simple glyph of one contour, a square of 100 units.
fn square_glyph() -> Vec<u8> {
    let mut glyph = 1_i16.to_be_bytes().to_vec();
    glyph.extend_from_slice(&[0, 0, 0, 0, 0, 100, 0, 100]);
    // The last point 3; no instructions; four points on the curve:
    // (0, 0) by bytes of x and y; (100, 0), a byte of x up, y the same;
    // (100, 100), x the same, a byte of y up; (0, 100), a byte of x down,
    // y the same (section 5.3.3's flags).
    glyph.extend_from_slice(&[0, 3, 0, 0]);
    glyph.extend_from_slice(&[0x37, 0x33, 0x35, 0x23]);
    glyph.extend_from_slice(&[0, 100, 100]);
    glyph.extend_from_slice(&[0, 100]);
    glyph
}

/// A composite glyph of the records `components`, each a component's glyph
/// and whether it names it in three bytes (flag 0x2000), at no offset.
fn composite_glyph(components: &[(u32, bool)]) -> Vec<u8> {
    let mut glyph = (-1_i16).to_be_bytes().to_vec();
    glyph.extend_from_slice(&[0, 0, 0, 0, 0, 100, 0, 100]);
    for (index, &(component, wide)) in components.iter().enumerate() {
        // ARGS_ARE_XY_VALUES; MORE_COMPONENTS but for the last.
        let more = if index + 1 < components.len() {
            0x0020
        } else {
            0
        };
        let width = if wide { 0x2000 } else { 0 };
        let flags: u16 = 0x0002 | more | width;
        glyph.extend_from_slice(&flags.to_be_bytes());
        let bytes = component.to_be_bytes();
        glyph.extend_from_slice(if wide { &bytes[1..] } else { &bytes[2..] });
        glyph.extend_from_slice(&[0, 0]);
    }
    glyph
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
    /// Further fonts of the page's resources, beside the standard `/F`.
    fonts: String,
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
            fonts: String::new(),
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
                        "<< /Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> {} >> \
                         {} >>",
                        self.fonts, self.resources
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

/// `prefix` and `run` bytes of `byte` after it, deflated (RFC 1951) in one
/// block of the fixed codes: `prefix` and the first `byte` as literals,
/// then copies of 258 bytes at a distance of one, to at least `run` bytes
/// of `byte`.
fn deflated_after(prefix: &[u8], byte: u8, run: u64) -> Vec<u8> {
    let mut bits = Bits::start();
    for &literal_byte in prefix {
        literal(&mut bits, literal_byte);
    }
    literal(&mut bits, byte);
    let mut written = 1;
    while written < run {
        copy(&mut bits, 1);
        written += 258;
    }
    bits.end()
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
