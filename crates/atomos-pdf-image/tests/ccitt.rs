// SPDX-License-Identifier: Apache-2.0

//! `CCITTFaxDecode` (ISO 32000-2 section 7.4.6) through the syntax and the
//! crate's codec: Table 11's parameters read and their defaults, the
//! image's height before `/Rows`, the rows kept packed with black as
//! `/BlackIs1` says, a picture broken part of the way kept, and the fuel.

mod common;

use atomos_budget::{Budget, Limits as BudgetLimits, Resource, Stop};
use atomos_ccitt::{Coding, PackedRows, Parameters};
use atomos_pdf_image::{Decoder, ImageAttributes};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::filter::{ImageCodec, ImageFilter, ImageRefusal, SampleLayout};
use atomos_pdf_syntax::object::Dictionary;

use common::{context, context_with, decode_inline, fixture, image};

/// A row of eight black pixels in T.4's one-dimensional coding: a white
/// run of 0 (`00110101`), a black run of 8 (`000101`), and two bits of
/// padding (T.4 Tables 2 and 3).
const EIGHT_BLACK: [u8; 2] = [0b0011_0101, 0b0001_0100];

/// An image dictionary that states `height` rows, or none.
fn fax_of_height(height: u32) -> ImageAttributes {
    ImageAttributes {
        width: 8,
        height,
        bits_per_component: Some(1),
        components: Some(1),
        ..ImageAttributes::default()
    }
}

/// The layout of a picture of 8 columns and `height` rows, one bit a pixel.
fn packed(height: u32) -> SampleLayout {
    SampleLayout {
        width: 8,
        height,
        components: 1,
        bits_per_component: 1,
    }
}

/// Verifies: REQ-PDF-21, REQ-PDF-24. Technique: partition. Oracle: reference.
/// Upstream's `issue1258` and `unknown_rows` (hayro-syntax's ccitt
/// adapter): a row of eight black pixels decodes, whether `/Rows` states
/// it or the data ends it, to one packed byte, black as 0 (`/BlackIs1`
/// false, its default).
#[test]
fn a_picture_of_one_row_decodes_with_and_without_its_rows_stated() {
    for entries in [
        "/F /CCF /DP << /K 0 /Columns 8 /Rows 1 >>",
        "/F /CCF /DP << /K 0 /Columns 8 >>",
    ] {
        let (decoded, codes) =
            decode_inline(&context(), entries, &EIGHT_BLACK, fax_of_height(0), None);
        assert_eq!(codes, [], "{entries}");
        let image = image(decoded);
        assert!(image.complete);
        assert_eq!(image.samples, [0x00], "{entries}");
        assert_eq!(image.description.layout, packed(1), "{entries}");
    }
}

/// Verifies: REQ-PDF-21. Technique: decision-table. Oracle: specification.
/// `/BlackIs1` true writes black as 1; the image's `/Height` decides the
/// rows before `/Rows`, and the rows it states beyond the data's are white
/// (the data ends after one row, its padding no row: the second is white,
/// as a fax receiver fills the rest of a page, and nothing is said).
#[test]
fn black_is_1_and_the_image_s_height_decide_the_samples() {
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /CCF /DP << /K 0 /Columns 8 /BlackIs1 true >>",
        &EIGHT_BLACK,
        fax_of_height(1),
        None,
    );
    assert_eq!(codes, []);
    assert_eq!(image(decoded).samples, [0xFF]);

    let (decoded, codes) = decode_inline(
        &context(),
        "/F /CCF /DP << /K 0 /Columns 8 /Rows 5 >>",
        &EIGHT_BLACK,
        fax_of_height(2),
        None,
    );
    let image = image(decoded);
    assert_eq!(image.description.layout, packed(2));
    assert_eq!(image.samples, [0x00, 0xFF]);
    assert_eq!(codes, []);
    assert!(image.complete);
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: specification.
/// `/K` above 0 is T.4's two-dimensional coding: a row whose tag bit says
/// one-dimensional (`1`, then the row of eight black pixels) decodes as
/// that row.
#[test]
fn k_above_0_reads_two_dimensional_coding() {
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /CCF /DP << /K 1 /Columns 8 /Rows 1 >>",
        &[0b1001_1010, 0b1000_1010],
        fax_of_height(0),
        None,
    );
    assert_eq!(codes, []);
    assert_eq!(image(decoded).samples, [0x00]);
}

/// Verifies: REQ-PDF-21. Technique: fault-injection. Oracle: specification.
/// A picture whose data breaks after a row (`00000000 1`, a code in no
/// table) keeps that row, fills the rest it states white, and is said as
/// incomplete, its row standing.
#[test]
fn a_picture_broken_after_a_row_keeps_it() {
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /CCF /DP << /K 0 /Columns 8 /Rows 2 >>",
        &[0b0011_0101, 0b0001_0100, 0b0000_0010],
        fax_of_height(0),
        None,
    );
    assert_eq!(codes, [Code::ImageIncomplete]);
    assert!(!decoded.is_complete());
    let image = image(decoded);
    assert!(!image.complete);
    assert_eq!(image.samples, [0x00, 0xFF]);
}

/// A white row of 1728 pixels, Table 11's default `/Columns`, in T.4's
/// one-dimensional coding: the white make-up code of 1728 (`010011011`)
/// and the white run of 0 (`00110101`), padded with zero bits.
const WHITE_1728: [u8; 3] = [0b0100_1101, 0b1001_1010, 0b1000_0000];

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: specification.
/// Table 11's defaults: no `/DecodeParms` reads `/K` 0 and `/Columns`
/// 1728, and a `/Columns` of 0 is no width and reads the default: the
/// default's white row decodes as one row of 216 white bytes.
#[test]
fn absent_parameters_read_table_11_s_defaults() {
    for entries in ["/F /CCF", "/F /CCF /DP << /Columns 0 >>"] {
        let (decoded, _) = decode_inline(&context(), entries, &WHITE_1728, fax_of_height(0), None);
        let image = image(decoded);
        assert_eq!(image.description.layout.width, 1728, "{entries}");
        assert!(image.description.layout.height >= 1, "{entries}");
        assert_eq!(image.samples[..216], [0xFF; 216], "{entries}");
    }
}

/// Verifies: REQ-PDF-21. Technique: partition. Oracle: specification.
/// Data whose first code is in no table of T.4's or T.6's (`0000001`, an
/// extension, then ones) gives no image, said as malformed, no row
/// decoded.
#[test]
fn data_that_decodes_to_no_row_gives_no_image() {
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /CCF /DP << /K -1 /Columns 8 /Rows 1 >>",
        &[0x03, 0xFC],
        fax_of_height(0),
        None,
    );
    assert_eq!(codes, [Code::ImageMalformed]);
    assert!(decoded.into_image().is_err());
}

/// Verifies: REQ-PDF-17, REQ-PDF-18. Technique: boundary. Oracle: specification.
/// A stated height of 65,535 rows the data does not hold is filled white
/// in one reservation of the budget the codec is handed, refused by a
/// budget a byte short of it, directly and through the syntax, which says
/// it as the budget's end (and decodes it with room for its own bytes);
/// no work left stops the decode before its first
/// row, said as the budget's end.
#[test]
fn the_rows_a_height_states_are_reserved_and_the_decode_fuelled() {
    let reading = context();
    let (parameters, _) =
        Dictionary::read_inline(b"/K 0 /Columns 8 ID ", &reading).expect("the parameters");
    let document = context();
    let adapter = Decoder::new(&document, fax_of_height(65_535));
    let exact = Budget::new(BudgetLimits {
        bytes: 65_535,
        work: u64::MAX,
    });
    let image = adapter
        .decode(ImageFilter::CcittFax, &EIGHT_BLACK, &parameters, &exact)
        .expect("decoded");
    assert_eq!(image.samples.len(), 65_535);
    drop(image);
    assert_eq!(exact.drawn(Resource::Bytes), 0);

    let short = Budget::new(BudgetLimits {
        bytes: 65_534,
        work: u64::MAX,
    });
    assert!(matches!(
        adapter.decode(ImageFilter::CcittFax, &EIGHT_BLACK, &parameters, &short),
        Err(ImageRefusal::Stopped(Stop::Exhausted(_)))
    ));

    // Through the syntax, which holds bytes of its own beside the codec's
    // (its list of filters): twice the rows' bytes decode the inline image,
    // and a byte fewer than the rows' is said as the budget's end.
    let context = context_with(BudgetLimits {
        bytes: 2 * 65_535,
        work: u64::MAX,
    });
    let (decoded, codes) = decode_inline(
        &context,
        "/F /CCF /DP << /K 0 /Columns 8 >>",
        &EIGHT_BLACK,
        fax_of_height(65_535),
        None,
    );
    assert_eq!(codes, []);
    assert_eq!(common::image(decoded).samples.len(), 65_535);
    assert_eq!(context.budget().drawn(Resource::Bytes), 0);
    let context = context_with(BudgetLimits {
        bytes: 65_534,
        work: u64::MAX,
    });
    let (decoded, codes) = decode_inline(
        &context,
        "/F /CCF /DP << /K 0 /Columns 8 >>",
        &EIGHT_BLACK,
        fax_of_height(65_535),
        None,
    );
    assert!(decoded.is_exhausted());
    assert_eq!(codes, [Code::BudgetExhausted]);

    let context = context_with(BudgetLimits {
        bytes: u64::MAX,
        work: 0,
    });
    let (decoded, codes) = decode_inline(
        &context,
        "/F /CCF /DP << /K 0 /Columns 8 >>",
        &EIGHT_BLACK,
        fax_of_height(1),
        None,
    );
    assert!(decoded.is_exhausted());
    assert_eq!(codes, [Code::BudgetExhausted]);
}

/// Verifies: REQ-PDF-18, REQ-PDF-25. Technique: boundary. Oracle:
/// specification. (Two bytes of data stating a billion rows of 8 pixels --
/// a gigabyte of white rows the stream's limit would hold -- buy the work
/// of the rows their bits may hold and no more: the fill of the rest is
/// refused before a row is made, with no byte drawn and under a
/// thousandth of the rows' work spent.)
#[test]
fn a_height_the_data_does_not_pay_for_is_refused_before_its_rows() {
    let unlimited = context();
    let (decoded, codes) = decode_inline(
        &unlimited,
        "/F /CCF /DP << /K 0 /Columns 8 /Rows 1000000000 >>",
        &EIGHT_BLACK,
        fax_of_height(1_000_000_000),
        None,
    );
    assert_eq!(codes, [Code::BudgetExhausted]);
    assert!(decoded.is_exhausted());
    drop(decoded);
    assert_eq!(unlimited.budget().drawn(Resource::Bytes), 0);
    let spent = unlimited.budget().drawn(Resource::Work);
    assert!(spent < 1_000_000, "{spent} units of a billion rows' work");
}

/// The picture of `tests/fixtures/ccitt/`'s streams, upstream hayro's of
/// 211 by 96 (its README).
fn picture_211_by_96() -> ImageAttributes {
    ImageAttributes {
        width: 211,
        height: 96,
        bits_per_component: Some(1),
        components: Some(1),
        ..ImageAttributes::default()
    }
}

/// `tests/fixtures/ccitt/<name>.bin` decoded by atomos-ccitt itself under
/// `parameters`, black as 0, filled to 96 rows: what the PDF side must
/// give when it reads those parameters from the stream's dictionary.
fn decoded_directly(name: &str, parameters: &Parameters) -> Vec<u8> {
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    let mut rows = PackedRows::new(211, false, &budget);
    atomos_ccitt::decode(
        &fixture(&format!("ccitt/{name}.bin")),
        parameters,
        &mut rows,
        &budget,
    )
    .expect("the stream decodes under its own parameters");
    rows.fill_to(96).expect("unlimited");
    rows.into_parts().0
}

/// Verifies: REQ-PDF-21. Technique: decision-table. Oracle: relation.
/// Each entry of Table 11 the dictionary holds reaches the decoder under
/// its own name: `/K`, `/EndOfLine`, `/EncodedByteAlign`, `/EndOfBlock`,
/// `/Columns` and `/Rows`, each stream decoding through the syntax as
/// atomos-ccitt decodes it under the parameters it was coded with; a
/// stream read without the entry it was coded with does not.
#[test]
fn every_entry_of_table_11_reaches_the_decoder() {
    let base = Parameters {
        columns: 211,
        rows: Some(96),
        coding: Coding::Group3OneDimensional,
        end_of_line: false,
        encoded_byte_align: false,
        end_of_block: true,
        damaged_rows_before_error: 0,
    };
    for (name, entries, parameters) in [
        (
            "g3_1d_eol",
            "/K 0 /EndOfLine true /Columns 211 /Rows 96",
            Parameters {
                end_of_line: true,
                ..base
            },
        ),
        (
            "g3_2d_byte_align",
            "/K 1 /EncodedByteAlign true /Columns 211 /Rows 96",
            Parameters {
                coding: Coding::Group3TwoDimensional,
                encoded_byte_align: true,
                ..base
            },
        ),
        (
            "g4_eofb",
            "/K -1 /EndOfBlock true /Columns 211 /Rows 96",
            Parameters {
                coding: Coding::Group4,
                ..base
            },
        ),
    ] {
        let expected = decoded_directly(name, &parameters);
        let (decoded, codes) = decode_inline(
            &context(),
            &format!("/F /CCF /DP << {entries} >>"),
            &fixture(&format!("ccitt/{name}.bin")),
            picture_211_by_96(),
            None,
        );
        assert_eq!(codes, [], "{name}");
        assert_eq!(image(decoded).samples, expected, "{name}");
    }

    // Byte-aligned rows read as if they were not: a different picture, or
    // none.
    let expected = decoded_directly(
        "g3_2d_byte_align",
        &Parameters {
            coding: Coding::Group3TwoDimensional,
            encoded_byte_align: true,
            ..base
        },
    );
    let (decoded, _) = decode_inline(
        &context(),
        "/F /CCF /DP << /K 1 /Columns 211 /Rows 96 >>",
        &fixture("ccitt/g3_2d_byte_align.bin"),
        picture_211_by_96(),
        None,
    );
    assert!(
        decoded
            .into_image()
            .map_or(true, |image| image.samples != expected)
    );
}

/// Verifies: REQ-PDF-21. Technique: boundary. Oracle: specification.
/// `/DamagedRowsBeforeError` (Table 11): a stream with one row cut short
/// between its ends of line is broken under 0, said incomplete, and
/// decodes whole under 1, the damaged row replaced.
#[test]
fn damaged_rows_before_error_decides_a_damaged_row() {
    let entries = "/K 0 /EndOfLine true /Columns 211 /Rows 96";
    let (decoded, codes) = decode_inline(
        &context(),
        &format!("/F /CCF /DP << {entries} /DamagedRowsBeforeError 0 >>"),
        &fixture("ccitt/g3_1d_truncated_line.bin"),
        picture_211_by_96(),
        None,
    );
    assert_eq!(codes, [Code::ImageIncomplete]);
    assert!(!decoded.is_complete());

    let (decoded, codes) = decode_inline(
        &context(),
        &format!("/F /CCF /DP << {entries} /DamagedRowsBeforeError 1 >>"),
        &fixture("ccitt/g3_1d_truncated_line.bin"),
        picture_211_by_96(),
        None,
    );
    assert_eq!(codes, []);
    let image = image(decoded);
    assert!(image.complete);
    assert_eq!(image.samples.len(), 27 * 96);
}

/// Verifies: REQ-PDF-21, REQ-PDF-25. Technique: fault-injection. Oracle:
/// reference (the whole stream's decode). A Group 4 picture whose data
/// are cut inside its coded rows keeps the rows decoded before the cut as
/// the whole data give them, row by row, the rest white, and is said
/// incomplete: the decoder's own word that its data ended inside a row,
/// never a constant.
#[test]
fn a_picture_cut_inside_its_rows_keeps_them_and_is_incomplete() {
    let data = fixture("ccitt/g4_eofb.bin");
    let entries = "/F /CCF /DP << /K -1 /Columns 211 /Rows 96 /EndOfBlock true >>";
    let (whole, codes) = decode_inline(&context(), entries, &data, picture_211_by_96(), None);
    assert_eq!(codes, []);
    assert!(whole.is_complete());
    let whole = image(whole);
    let cut = &data[..data.len() / 2];
    let (decoded, codes) = decode_inline(&context(), entries, cut, picture_211_by_96(), None);
    assert_eq!(codes, [Code::ImageIncomplete]);
    assert!(!decoded.is_complete());
    let part = image(decoded);
    assert_eq!(part.description.layout, whole.description.layout);
    // The rows the cut data gave whole: all but the one they ended in.
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    let mut rows = PackedRows::new(211, false, &budget);
    let parameters = Parameters {
        columns: 211,
        rows: Some(96),
        coding: Coding::Group4,
        end_of_line: false,
        encoded_byte_align: false,
        end_of_block: true,
        damaged_rows_before_error: 0,
    };
    let extent = atomos_ccitt::decode(cut, &parameters, &mut rows, &budget).expect("lenient");
    assert!(extent.truncated);
    let standing = usize::try_from(extent.rows - 1).expect("rows fit");
    assert!(standing > 0 && standing < 95, "{standing} rows");
    let row_bytes = 211_usize.div_ceil(8);
    for row in 0..standing {
        let at = row * row_bytes..(row + 1) * row_bytes;
        assert_eq!(part.samples[at.clone()], whole.samples[at], "row {row}");
    }
}

/// Verifies: REQ-PDF-21, REQ-PDF-25. Technique: boundary value analysis
/// (no byte; three bytes of no fax a picture's rows could be). Oracle:
/// specification. A fax stream that decodes no row is no picture: empty
/// data give no image, said truncated, no row decoded, never a white
/// picture marked complete; three bytes 0xFF under the defaults' 1,728
/// columns end inside their first row, and give none either; nor does a
/// Group 3 stream with end-of-line codes cut inside its first row, which
/// is cut, not damaged.
#[test]
fn a_fax_stream_of_no_row_is_refused() {
    for data in [&b""[..], &[0xFF; 3][..]] {
        let (decoded, codes) = decode_inline(&context(), "/F /CCF", data, fax_of_height(16), None);
        assert_eq!(codes, [Code::ImageTruncated], "{data:?}");
        assert!(!decoded.is_complete());
        assert!(decoded.into_image().is_err());
    }
    // A Group 3 stream led by its end-of-line code, cut inside its first
    // row: the data's end, not a damaged row.
    let eol = fixture("ccitt/g3_1d_eol.bin");
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /CCF /DP << /K 0 /EndOfLine true /Columns 211 /Rows 96 >>",
        &eol[..3],
        picture_211_by_96(),
        None,
    );
    assert_eq!(codes, [Code::ImageTruncated]);
    assert!(decoded.into_image().is_err());
}
