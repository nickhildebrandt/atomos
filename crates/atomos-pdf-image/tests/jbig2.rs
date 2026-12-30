// SPDX-License-Identifier: Apache-2.0

//! `JBIG2Decode` (ISO 32000-2 section 7.4.7) through the syntax and the
//! crate's codec, as the interpreter decodes an image: an embedded page
//! and its `/JBIG2Globals`, each a stream of the file.
//!
//! The streams of `tests/fixtures/jbig2/` are upstream hayro's test files
//! split as a PDF holds them, and the pictures upstream's references (its
//! README says how); a decode is held to the picture, turned to PDF's
//! sense: JBIG2's 1 is black, a PDF image's 1 white.

mod common;

use atomos_budget::{Budget, Cancellation, Limits as BudgetLimits, Stop};
use atomos_pdf_image::{Decoder, FUEL_FLOOR, ImageAttributes};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::filter::{ImageCodec, ImageFilter, ImageRefusal, SampleLayout};
use atomos_pdf_syntax::object::Dictionary;

use common::{
    context, context_with, decode_inline, decode_object, decode_object_as, file, fixture, image,
    open, stream_object,
};

/// A picture of one bit a pixel: its size and its pixels, true for black.
struct Picture {
    width: u32,
    height: u32,
    black: Vec<Vec<bool>>,
}

impl Picture {
    /// The raw PBM (P4) `tests/fixtures/jbig2/<name>.pbm`.
    fn read(name: &str) -> Self {
        let data = fixture(&format!("jbig2/{name}.pbm"));
        let text = String::from_utf8_lossy(&data[..16]);
        let mut words = text.split_ascii_whitespace();
        assert_eq!(words.next(), Some("P4"));
        let width: u32 = words
            .next()
            .and_then(|word| word.parse().ok())
            .expect("a width");
        let height: u32 = words
            .next()
            .and_then(|word| word.parse().ok())
            .expect("a height");
        let header = format!("P4\n{width} {height}\n").len();
        let stride = usize::try_from(width.div_ceil(8)).expect("small");
        let black = data[header..]
            .chunks_exact(stride)
            .map(|row| {
                (0..usize::try_from(width).expect("small"))
                    .map(|x| row[x / 8] & (0x80 >> (x % 8)) != 0)
                    .collect()
            })
            .collect::<Vec<Vec<bool>>>();
        assert_eq!(black.len(), usize::try_from(height).expect("small"));
        Self {
            width,
            height,
            black,
        }
    }

    /// The samples of a PDF image of 1 bit a pixel, `width` by `height`,
    /// of this picture at its top left, white beyond it: 1 white, each row
    /// padded to a byte with 0.
    fn samples(&self, width: u32, height: u32) -> Vec<u8> {
        let stride = usize::try_from(width.div_ceil(8)).expect("small");
        let mut samples = Vec::new();
        for y in 0..height {
            let mut row = vec![0_u8; stride];
            for x in 0..width {
                let black = self
                    .black
                    .get(usize::try_from(y).expect("small"))
                    .and_then(|row| row.get(usize::try_from(x).expect("small")))
                    .copied()
                    .unwrap_or(false);
                if !black {
                    let x = usize::try_from(x).expect("small");
                    row[x / 8] |= 0x80 >> (x % 8);
                }
            }
            samples.extend(row);
        }
        samples
    }
}

/// The layout of a bilevel image of `width` by `height`.
fn bilevel(width: u32, height: u32) -> SampleLayout {
    SampleLayout {
        width,
        height,
        components: 1,
        bits_per_component: 1,
    }
}

/// A file whose object 4 is the globals of the split file `name` and
/// object 5 its page, an image of `width` by `height` (none where 0) that
/// names the globals when `globals` says so.
fn document(name: &str, width: u32, height: u32, globals: bool) -> Vec<u8> {
    let size = if width > 0 {
        format!("/Width {width} /Height {height}")
    } else {
        String::new()
    };
    let parameters = if globals {
        "/DecodeParms << /JBIG2Globals 4 0 R >>"
    } else {
        ""
    };
    file(&[
        stream_object("", &fixture(&format!("jbig2/{name}.globals"))),
        stream_object(
            &format!(
                "/Type /XObject /Subtype /Image {size} /ColorSpace /DeviceGray \
                 /BitsPerComponent 1 /Filter /JBIG2Decode {parameters}"
            ),
            &fixture(&format!("jbig2/{name}.page")),
        ),
    ])
}

/// Verifies: REQ-PDF-20, REQ-PDF-24. Technique: scenario. Oracle: reference.
/// An embedded page drawing on its globals -- a symbol dictionary, a
/// pattern dictionary -- decodes to its picture, packed in PDF's sense,
/// each row's bits past the width 0, its bytes and no more reserved.
#[test]
fn an_embedded_page_with_its_globals_decodes_to_its_picture() {
    for (name, reference) in [("symbol_global", "honeycomb"), ("halftone_global", "maze")] {
        let picture = Picture::read(reference);
        let document = open(document(name, picture.width, picture.height, true));
        let (decoded, codes) = decode_object(&document, 5);
        assert_eq!(codes, [], "{name}");
        let image = image(decoded);
        assert_eq!(
            image.description.layout,
            bilevel(picture.width, picture.height),
            "{name}"
        );
        assert_eq!(
            image.samples,
            picture.samples(picture.width, picture.height),
            "{name}"
        );
        assert_eq!(
            image.reservation.bytes(),
            u64::try_from(image.samples.len()).expect("small")
        );
        assert!(image.complete);
    }
}

/// Verifies: REQ-PDF-18, REQ-PDF-20. Technique: boundary value analysis
/// (archreview r82's sixth stream: a halftone grid of 1,179,682 by 18
/// cells, every one off its region, on a page of 155 by 101). Oracle:
/// the other decoders (jbig2dec 0.20 draws it in 0.52 s; `atomos-jbig2`'s
/// own test measures 125,078 units of its priced work). Through the
/// interpreter's codec the page is decoded whole within the fuel its size
/// buys -- [`FUEL_FLOOR`] of 2^17 beyond its samples, rows and bytes --,
/// never refused as the budget's end.
#[test]
fn a_halftone_grid_of_21_million_cells_decodes_within_its_fuel() {
    let name = "halftone_grid_of_21_million_cells_off_its_region";
    let document = open(document(name, 155, 101, true));
    let (decoded, codes) = decode_object(&document, 5);
    assert_eq!(codes, []);
    assert!(decoded.is_complete());
    assert_eq!(image(decoded).description.layout, bilevel(155, 101));
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: specification.
/// Without the globals it draws on, a page's text region places no
/// symbol and is left out: the page is white, and said incomplete.
#[test]
fn without_its_globals_a_page_places_none_of_their_symbols() {
    let picture = Picture::read("honeycomb");
    let document = open(document(
        "symbol_global",
        picture.width,
        picture.height,
        false,
    ));
    let (decoded, codes) = decode_object(&document, 5);
    assert_eq!(codes, [Code::ImageIncomplete]);
    assert!(!decoded.is_complete());
    let blank = Picture {
        black: Vec::new(),
        ..picture
    };
    assert_eq!(
        image(decoded).samples,
        blank.samples(blank.width, blank.height)
    );
}

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: specification.
/// Globals cut inside their first segment's header hold no segment, as a
/// cut stream ends (T.88 Annex D.3 read leniently): the page decodes as
/// without them, white and said incomplete.
#[test]
fn globals_cut_short_are_none() {
    let picture = Picture::read("honeycomb");
    let document = open(file(&[
        stream_object("", b"\x00\x00"),
        stream_object(
            "/Type /XObject /Subtype /Image /Width 163 /Height 109 /BitsPerComponent 1 \
             /Filter /JBIG2Decode /DecodeParms << /JBIG2Globals 4 0 R >>",
            &fixture("jbig2/symbol_global.page"),
        ),
    ]));
    let (decoded, codes) = decode_object(&document, 5);
    assert_eq!(codes, [Code::ImageIncomplete]);
    assert!(!decoded.is_complete());
    let blank = Picture {
        black: Vec::new(),
        ..picture
    };
    assert_eq!(
        image(decoded).samples,
        blank.samples(blank.width, blank.height)
    );
}

/// Verifies: REQ-PDF-20, REQ-PDF-17. Technique: boundary. Oracle: reference.
/// The page is decoded at the size the image dictionary states -- cut
/// off where it is smaller, white beyond the page where it is larger,
/// by a pixel and by many -- and at its own where the dictionary states
/// none.
#[test]
fn a_page_is_decoded_at_the_size_its_image_states() {
    let picture = Picture::read("honeycomb");
    let (width, height) = (picture.width, picture.height);
    for (stated_width, stated_height) in [
        (width - 1, height - 1),
        (1, 1),
        (width + 1, height + 1),
        (width + 77, height + 3),
    ] {
        let document = open(document("symbol_global", stated_width, stated_height, true));
        let (decoded, codes) = decode_object(&document, 5);
        assert_eq!(codes, [], "{stated_width}x{stated_height}");
        let image = image(decoded);
        assert_eq!(
            image.description.layout,
            bilevel(stated_width, stated_height)
        );
        assert_eq!(
            image.samples,
            picture.samples(stated_width, stated_height),
            "{stated_width}x{stated_height}"
        );
    }

    let document = open(document("symbol_global", 0, 0, true));
    let (decoded, codes) = decode_object_as(&document, 5, ImageAttributes::default(), None);
    assert_eq!(codes, []);
    let image = image(decoded);
    assert_eq!(image.description.layout, bilevel(width, height));
    assert_eq!(image.samples, picture.samples(width, height));
}

/// The decode of `symbol_global.page` alone, an inline image of 163 by
/// 109, under a budget of `bytes` and `work`: without the globals its
/// text region draws on, the region is left out and the page said
/// incomplete.
fn page_alone(bytes: u64, work: u64) -> (bool, Vec<Code>) {
    let context = context_with(BudgetLimits { bytes, work });
    let attributes = ImageAttributes {
        width: 163,
        height: 109,
        ..ImageAttributes::default()
    };
    let (decoded, codes) = decode_inline(
        &context,
        "/F /JBIG2Decode",
        &fixture("jbig2/symbol_global.page"),
        attributes,
        None,
    );
    (decoded.into_image().is_ok(), codes)
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: invariant.
/// The least budget a page decodes under holds at least its packed rows;
/// one byte fewer is refused, said as the budget's end, with no image.
#[test]
fn a_page_reserves_its_bitmap_before_it_makes_it() {
    let (mut low, mut high) = (0_u64, 1 << 24);
    assert!(page_alone(high, u64::MAX).0);
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if page_alone(middle, u64::MAX).0 {
            high = middle;
        } else {
            low = middle;
        }
    }
    assert!(high >= 21 * 109, "{high}");
    assert_eq!(
        page_alone(high - 1, u64::MAX),
        (false, vec![Code::BudgetExhausted])
    );
}

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// A page decodes within the floor of fuel; with no work to spend it is
/// refused, said as the budget's end; a stale request stops it.
#[test]
fn a_page_spends_its_fuel_and_stops_at_a_stale_request() {
    assert_eq!(
        page_alone(u64::MAX, FUEL_FLOOR),
        (true, vec![Code::ImageIncomplete])
    );
    assert_eq!(
        page_alone(u64::MAX, 0),
        (false, vec![Code::BudgetExhausted])
    );

    let cancellation = Cancellation::new();
    let stale = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
    cancellation.advance();
    let unlimited = context();
    let decoder = Decoder::new(&unlimited, ImageAttributes::default());
    assert!(matches!(
        decoder.decode(
            ImageFilter::Jbig2,
            &fixture("jbig2/symbol_global.page"),
            &Dictionary::empty(),
            &stale
        ),
        Err(ImageRefusal::Stopped(Stop::Cancelled(_)))
    ));
}

/// Verifies: REQ-PDF-20, REQ-PDF-25. Technique: fault-injection. Oracle: specification.
/// Data too short for a segment's header give no image, said truncated;
/// globals whose first segment's header is refused -- a count of five
/// referred segments, which T.88 7.2.4 does not allow -- give none, said
/// as malformed data.
#[test]
fn data_that_is_no_page_gives_no_image() {
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /JBIG2Decode",
        b"no page",
        ImageAttributes::default(),
        None,
    );
    assert_eq!(codes, [Code::ImageTruncated]);
    assert!(decoded.into_image().is_err());

    let document = open(file(&[
        stream_object("", b"\x00\x00\x00\x00\x00\xA0\x00\x00\x00\x00\x00"),
        stream_object(
            "/Type /XObject /Subtype /Image /Width 163 /Height 109 /BitsPerComponent 1 \
             /Filter /JBIG2Decode /DecodeParms << /JBIG2Globals 4 0 R >>",
            &fixture("jbig2/symbol_global.page"),
        ),
    ]));
    let (decoded, codes) = decode_object(&document, 5);
    assert_eq!(codes, [Code::ImageMalformed]);
    assert!(decoded.into_image().is_err());
}

/// Verifies: REQ-PDF-20, REQ-PDF-25. Technique: fault-injection (a
/// generic region's coded data cut in its middle). Oracle: the whole
/// stream's decode. Whole, the page is complete and nothing is said; cut,
/// it is incomplete, said once, and the rows decoded before the cut equal
/// the whole decode's -- at least a quarter of them where half the coded
/// data stands -- the rest white.
#[test]
fn a_page_cut_inside_its_region_keeps_the_rows_before_and_is_incomplete() {
    let data = fixture("jbig2/generic_template0.page");
    let (whole, codes) = decode_inline(
        &context(),
        "/F /JBIG2Decode",
        &data,
        ImageAttributes::default(),
        None,
    );
    assert_eq!(codes, []);
    assert!(whole.is_complete());
    let whole = image(whole);

    // The page information (30 bytes) and the region's header (11): its
    // data from 41 on, the first 26 its fields, then half its coded data.
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /JBIG2Decode",
        &data[..41 + 26 + 226],
        ImageAttributes::default(),
        None,
    );
    assert_eq!(codes, [Code::ImageIncomplete]);
    assert!(!decoded.is_complete());
    let cut = image(decoded);
    assert_eq!(cut.description.layout, whole.description.layout);
    let layout = whole.description.layout;
    let row_bytes = usize::try_from(layout.width.div_ceil(8)).expect("small");
    let rows = usize::try_from(layout.height).expect("small");
    let equal = cut
        .samples
        .chunks_exact(row_bytes)
        .zip(whole.samples.chunks_exact(row_bytes))
        .take_while(|(cut, whole)| cut == whole)
        .count();
    assert!(equal >= rows / 4 && equal < rows, "{equal} rows equal");
    let tail = layout.width % 8;
    let last = if tail == 0 {
        0xFF
    } else {
        0xFF_u8 << (8 - tail)
    };
    for (y, row) in cut.samples.chunks_exact(row_bytes).enumerate().skip(equal) {
        let (end, body) = row.split_last().expect("a byte");
        assert!(
            body.iter().all(|&byte| byte == 0xFF) && *end == last,
            "row {y} after the cut is white"
        );
    }
}

/// Verifies: REQ-PDF-17, REQ-PDF-18. Technique: boundary. Oracle: specification.
/// A size the image dictionary states buys no work until its page's bytes
/// are held: a page of 2^22 by 2^22 pixels, 2 TiB packed, is refused as
/// the budget's end before its globals or its segments are decoded.
#[test]
fn a_stated_size_the_budget_cannot_hold_buys_no_work() {
    let side = 1 << 22;
    // The work spent on stream 5 of a fresh document: decoded with the
    // crate's codec, or with one that refuses at once -- the syntax's own
    // reading of the stream and its parameters alone.
    let spent = |crate_s: bool| {
        let document = open(document("symbol_global", side, side, true));
        let work = || {
            document
                .context()
                .budget()
                .drawn(atomos_budget::Resource::Work)
        };
        let before = work();
        let codes = if crate_s {
            let (decoded, codes) = decode_object(&document, 5);
            assert!(decoded.into_image().is_err());
            codes
        } else {
            let _refused = common::stream(&document, 5).decode(document.context(), Some(&Refusing));
            Vec::new()
        };
        (work() - before, codes)
    };
    let (syntax, _) = spent(false);
    let (with_codec, codes) = spent(true);
    assert_eq!(codes, [Code::BudgetExhausted]);
    assert_eq!(with_codec, syntax, "no work was spent on the page");
}

/// A codec that refuses every image at once, spending nothing.
struct Refusing;

impl ImageCodec for Refusing {
    fn decode(
        &self,
        _: ImageFilter,
        _: &[u8],
        _: &Dictionary<'_>,
        _: &Budget,
    ) -> Result<atomos_pdf_syntax::filter::DecodedImage, ImageRefusal> {
        Err(ImageRefusal::Malformed("no image"))
    }
}
