// SPDX-License-Identifier: Apache-2.0

//! The stream filters of ISO 32000-2 section 7.4 and `BrotliDecode`, read
//! through the public API: each test writes a small file whose object 4
//! is the stream, opens it and decodes the stream with
//! [`Stream::decode`]. Each filter against its reference -- the
//! specification's rules and examples, Python's `base64` and `zlib`,
//! libtiff's LZW, the google/brotli repository's test data -- the PNG and
//! TIFF predictors against their specifications, worked by hand; the
//! budget at its boundaries (decompression bombs), the image codec
//! interface, external streams and a stale request; and, as properties,
//! every encoder written here round-tripping and no input decoding past
//! its budget.

mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;

use atomos_archive_decoder::{Lzw, brotli_memory};
use atomos_budget::{Budget, Cancellation, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::filter::{
    Decoded, DecodedImage, EmbeddedColour, Filter, ImageCodec, ImageDescription, ImageFilter,
    ImageRefusal, SampleLayout,
};
use atomos_pdf_syntax::object::{Dictionary, ObjectIdentifier, Stream};
use proptest::prelude::*;

use common::{Place, Writer, codes, context, deflated, one_page};

/// A one-page file whose object 4 is a stream of `data` with `dictionary`'s
/// entries beside its `/Length`.
fn file_with_stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.stream(4, dictionary, data);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (4, Place::Written),
        ],
        "/Size 5 /Root 1 0 R",
        20,
    );
    writer.finish()
}

/// Object `number` of `document`, a stream.
fn stream(document: &Document, number: u32) -> Stream<'_> {
    document
        .cross_reference()
        .get::<Stream<'_>>(ObjectIdentifier::new(number, 0))
        .expect("the object is a stream")
}

/// The stream `dictionary` and `data` make, decoded with `context` and
/// `codec`, and the codes the document and the decode recorded. The
/// document is opened with a budget of its own, which its tables draw
/// on, so that `context`'s budget is the decode's alone.
fn decode_with(
    context: &Context,
    dictionary: &str,
    data: &[u8],
    codec: Option<&dyn ImageCodec>,
) -> (Decoded, Vec<Code>) {
    let document = Document::read(file_with_stream(dictionary, data), common::context())
        .expect("the file opens");
    let decoded = stream(&document, 4).decode(context, codec);
    let mut recorded = codes(&document);
    recorded.extend(
        context
            .diagnostics()
            .kept()
            .iter()
            .map(|diagnostic| diagnostic.code),
    );
    (decoded, recorded)
}

/// The stream `dictionary` and `data` make, decoded with no budget of its own.
fn decode(dictionary: &str, data: &[u8]) -> (Decoded, Vec<Code>) {
    decode_with(&context(), dictionary, data, None)
}

/// A context whose streams may each decode to `stream_floor` bytes (the
/// ratio held to 1, so that the floor is the limit of every small
/// stream), drawing on a document budget of `document` bytes.
fn bounded(document: u64, stream_floor: u64) -> (Context, Budget) {
    let budget = Budget::new(BudgetLimits {
        bytes: document,
        work: u64::MAX,
    });
    let limits = Limits::DEFAULT
        .with_stream_ratio(1)
        .with_stream_floor(stream_floor);
    (Context::new(budget.clone(), limits), budget)
}

/// `data` in ASCII base-85 as section 7.4.3 writes it, `z` for a whole
/// group of zeros, ended by `~>`.
fn ascii85(data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for chunk in data.chunks(4) {
        if chunk == [0, 0, 0, 0] {
            encoded.push(b'z');
            continue;
        }
        let mut group = [0_u8; 4];
        group[..chunk.len()].copy_from_slice(chunk);
        let mut value = u32::from_be_bytes(group);
        let mut digits = [0_u8; 5];
        for digit in digits.iter_mut().rev() {
            *digit = u8::try_from(value % 85).expect("a digit") + b'!';
            value /= 85;
        }
        encoded.extend_from_slice(&digits[..=chunk.len()]);
    }
    encoded.extend_from_slice(b"~>");
    encoded
}

/// `data` run-length encoded as section 7.4.5 describes: runs of two or
/// more equal bytes repeated, the rest literal, ended by 128.
fn run_length(data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    let mut literal: Vec<u8> = Vec::new();
    let mut rest = data;
    while let Some(&byte) = rest.first() {
        let run = rest
            .iter()
            .take(128)
            .take_while(|&&other| other == byte)
            .count();
        if run >= 2 {
            if !literal.is_empty() {
                encoded.push(u8::try_from(literal.len() - 1).expect("at most 128"));
                encoded.append(&mut literal);
            }
            encoded.push(u8::try_from(257 - run).expect("129 to 255"));
            encoded.push(byte);
        } else {
            literal.push(byte);
            if literal.len() == 128 {
                encoded.push(127);
                encoded.append(&mut literal);
            }
        }
        rest = &rest[run..];
    }
    if !literal.is_empty() {
        encoded.push(u8::try_from(literal.len() - 1).expect("at most 128"));
        encoded.append(&mut literal);
    }
    encoded.push(128);
    encoded
}

/// Codes written most significant bit first.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    filled: u32,
}

impl Bits {
    fn put(&mut self, code: u16, width: u32) {
        for bit in (0..width).rev() {
            if self.filled.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let last = self.bytes.last_mut().expect("a byte to fill");
            *last |= u8::from((code >> bit) & 1 == 1) << (7 - self.filled % 8);
            self.filled += 1;
        }
    }
}

/// `data` LZW-encoded as section 7.4.4.2 describes, written from its
/// text: a clear-table code first; the first code 10, 11 or 12 bits wide
/// is the one after entry 511, 1023 or 2047 is made (`early`), or after
/// entry 512, 1024 or 2048 (not); a full table of 4096 entries is cleared
/// (`clear_when_full`) or used as it is.
fn lzw(data: &[u8], early: bool, clear_when_full: bool) -> Vec<u8> {
    let width = |next: u16| {
        let made = next - 1;
        let (ten, eleven, twelve) = if early {
            (511, 1023, 2047)
        } else {
            (512, 1024, 2048)
        };
        if made >= twelve {
            12
        } else if made >= eleven {
            11
        } else if made >= ten {
            10
        } else {
            9
        }
    };
    let mut bits = Bits::default();
    let mut table: BTreeMap<(u16, u8), u16> = BTreeMap::new();
    let mut next: u16 = 258;
    bits.put(256, 9);
    let mut prefix: Option<u16> = None;
    for &byte in data {
        let Some(code) = prefix else {
            prefix = Some(u16::from(byte));
            continue;
        };
        if let Some(&longer) = table.get(&(code, byte)) {
            prefix = Some(longer);
            continue;
        }
        bits.put(code, width(next));
        if next < 4096 {
            table.insert((code, byte), next);
            next += 1;
        }
        if next == 4096 && clear_when_full {
            bits.put(256, width(next));
            table.clear();
            next = 258;
        }
        prefix = Some(u16::from(byte));
    }
    if let Some(code) = prefix {
        bits.put(code, width(next));
        if next < 4096 {
            next += 1;
        }
    }
    bits.put(257, width(next));
    bits.bytes
}

/// The image the libtiff fixture holds: 6,000 bytes of the C standard's
/// example linear congruential generator, bits 16 to 23 of each state.
fn generated(count: usize) -> Vec<u8> {
    let mut state: u64 = 1;
    (0..count)
        .map(|_| {
            state = (state * 1_103_515_245 + 12_345) % (1 << 31);
            u8::try_from((state >> 16) & 0xff).expect("a byte")
        })
        .collect()
}

// ---------------------------------------------------------------------
// ASCIIHexDecode (section 7.4.2)
// ---------------------------------------------------------------------

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (digits of
/// both cases, white-space between them, an odd final digit, a missing
/// `>`). Oracle: specification (ISO 32000-2 section 7.4.2: each pair of
/// digits one byte, white-space ignored, `>` the end, a final odd digit
/// read as if `0` followed it).
#[test]
fn hexadecimal_digits_decode_to_their_bytes_up_to_the_end_marker() {
    let dictionary = "/Filter /ASCIIHexDecode";
    for (data, expected) in [
        (&b"901fA3>"[..], &[0x90, 0x1f, 0xa3][..]),
        (b"90 1F\r\nA\t3\x0c>", &[0x90, 0x1f, 0xa3]),
        (b"901FA>", &[0x90, 0x1f, 0xa0]),
        (b"901FA3", &[0x90, 0x1f, 0xa3]),
        (b"61>62", &[0x61]),
        (b">", &[]),
    ] {
        let (decoded, codes) = decode(dictionary, data);
        assert_eq!(decoded.bytes(), expected);
        assert!(decoded.is_complete());
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: syntax testing (a byte that is no
/// digit). Oracle: specification (section 7.4.2: any other character is
/// an error); what came before it stands.
#[test]
fn a_byte_that_is_no_hexadecimal_digit_breaks_the_data_after_what_came_before() {
    let (decoded, codes) = decode("/Filter /AHx", b"4142G43>");
    assert_eq!(decoded.bytes(), b"AB");
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::FilterBroken]);
}

// ---------------------------------------------------------------------
// ASCII85Decode (section 7.4.3)
// ---------------------------------------------------------------------

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (whole
/// groups, `z`, final groups of two to four characters). Oracle:
/// reference implementation: Python 3's `base64.a85encode(data,
/// adobe=False)`, run as `python3 -I -c`, gave each body; the `~>` is
/// section 7.4.3's end of data, which Python leaves out.
#[test]
fn base_85_groups_decode_to_the_bytes_python_encoded() {
    for (body, expected) in [
        (
            &b"9jqo^BlbD-BleB1DJ+*+F(f,q"[..],
            &b"Man is distinguished"[..],
        ),
        (b"z", &[0, 0, 0, 0]),
        (b"z!<N", &[0, 0, 0, 0, 1, 2]),
        (b"s8W-!", &[0xff; 4]),
        (b"@:E^", b"abc"),
        (b"@:B", b"ab"),
        (b"!!!!", &[0, 0, 0]),
    ] {
        let data = [body, b"~>"].concat();
        let (decoded, codes) = decode("/Filter /ASCII85Decode", &data);
        assert_eq!(decoded.bytes(), expected);
        assert!(decoded.is_complete());
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (white-space
/// inside groups; the end of data as `~>`, as `~` alone, and missing).
/// Oracle: specification (section 7.4.3: white-space ignored; `~>` the
/// end), with Python's encoding of "Man " (`9jqo^`) as the group.
#[test]
fn white_space_is_ignored_and_the_data_ends_at_its_end_marker_or_its_end() {
    for data in [&b"9j qo\n^~>"[..], b"9jqo^~", b"9jqo^", b"9jqo^~>!!!!!"] {
        let (decoded, codes) = decode("/Filter /A85", data);
        assert_eq!(decoded.bytes(), b"Man ");
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: syntax testing (a character outside
/// `!` to `u`, `z` inside a group, a final group of one character, a
/// group worth more than 2^32 - 1). Oracle: specification (section 7.4.3
/// names each an error); the groups before stand.
#[test]
fn what_section_7_4_3_calls_an_error_breaks_the_data_after_the_groups_before() {
    for data in [
        &b"9jqo^v~>"[..],
        b"9jqo^!!z~>",
        b"9jqo^!~>",
        b"9jqo^uuuuu~>",
        b"9jqo^uuu~>",
    ] {
        let (decoded, codes) = decode("/Filter /ASCII85Decode", data);
        assert_eq!(decoded.bytes(), b"Man ");
        assert!(!decoded.is_complete());
        assert_eq!(codes, [Code::FilterBroken]);
    }
}

// ---------------------------------------------------------------------
// LZWDecode (section 7.4.4)
// ---------------------------------------------------------------------

/// Verifies: REQ-PDF-7. Technique: golden comparison. Oracle:
/// specification (ISO 32000-2 section 7.4.4.2, its example: the text
/// `-----A---B` as the codes 256 45 258 258 65 259 66 257 in 9 bits, the
/// bytes 80 0B 60 50 22 0C 0C 85 01), which reads the same under
/// `/EarlyChange` 0 and 1; the encoder written here gives those bytes.
#[test]
fn the_specification_example_decodes_under_both_early_change_values() {
    let encoded = [0x80, 0x0b, 0x60, 0x50, 0x22, 0x0c, 0x0c, 0x85, 0x01];
    assert_eq!(lzw(b"-----A---B", true, true), encoded);
    for dictionary in [
        "/Filter /LZWDecode",
        "/Filter /LZW /DecodeParms << /EarlyChange 1 >>",
        "/Filter /LZWDecode /DecodeParms << /EarlyChange 0 >>",
    ] {
        let (decoded, codes) = decode(dictionary, &encoded);
        assert_eq!(decoded.bytes(), b"-----A---B");
        assert!(decoded.is_complete());
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: golden comparison (6,000 bytes, past
/// the widths of 10, 11 and 12 bits and a full table cleared). Oracle:
/// reference implementation: libtiff's LZW encoder (through Python's
/// Pillow 11.1, `Image.save(..., compression="tiff_lzw")`, the strip's
/// bytes taken from the file) encoded `generated(6000)` as a 100 x 60
/// grey image; libtiff's LZW is the early-change form. Fixture
/// `lzw-libtiff.bin`, produced for this test.
#[test]
fn libtiff_lzw_decodes_with_the_default_early_change() {
    let encoded = std::fs::read("tests/fixtures/filters/lzw-libtiff.bin").expect("the fixture");
    let (decoded, codes) = decode("/Filter /LZWDecode", &encoded);
    assert_eq!(decoded.bytes(), generated(6000));
    assert!(decoded.is_complete());
    assert_eq!(codes, []);
}

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (a table
/// filled to 4096 entries and used on, without a clear-table code, under
/// both early-change values). Oracle: specification (section 7.4.4.2: a
/// full table grows no further) through the encoder written here.
#[test]
fn a_full_table_is_used_on_without_growing() {
    let data = generated(12_000);
    for (early, dictionary) in [
        (true, "/Filter /LZWDecode"),
        (
            false,
            "/Filter /LZWDecode /DecodeParms << /EarlyChange 0 >>",
        ),
    ] {
        let (decoded, codes) = decode(dictionary, &lzw(&data, early, false));
        assert_eq!(decoded.bytes(), data);
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: syntax testing (a code past the
/// table; the code of the entry being made as the first after a clear;
/// no end code). Oracle: specification (section 7.4.4.2: a code names an
/// entry made, or the one being made after a previous code); the codes
/// before stand.
#[test]
fn a_code_past_the_table_breaks_the_data_after_the_codes_before() {
    for (codes_written, expected, broken) in [
        (vec![256_u16, 65, 300], &b"A"[..], true),
        (vec![256, 258], b"", true),
        (vec![65, 66, 258], b"ABAB", false),
    ] {
        let mut bits = Bits::default();
        for code in codes_written {
            bits.put(code, 9);
        }
        let (decoded, codes) = decode("/Filter /LZWDecode", &bits.bytes);
        assert_eq!(decoded.bytes(), expected);
        assert_eq!(decoded.is_complete(), !broken);
        assert_eq!(codes.contains(&Code::FilterBroken), broken);
    }
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (a code past
/// the table right after the stream reaches its budget: the nine bytes of
/// `A`, `B`, `AB`, `BA` and `ABB` under a document budget of the decoder's
/// table, the list of its filters -- room for sixteen at first -- and nine
/// bytes). Oracle: specification (section 7.4.4.2): the byte asked past
/// the budget finds the broken code, which is said as what it is, every
/// byte before standing.
#[test]
fn a_code_past_the_table_just_after_the_budget_breaks_the_data() {
    let mut bits = Bits::default();
    for code in [256, 65, 66, 258, 259, 260, 300] {
        bits.put(code, 9);
    }
    let held = Lzw::PDF.memory()
        + u64::try_from(16 * size_of::<(Filter, Dictionary<'_>)>()).expect("small");
    let (context, _) = bounded(held + 9, 100_000);
    let (decoded, codes) = decode_with(&context, "/Filter /LZWDecode", &bits.bytes, None);
    assert_eq!(decoded.bytes(), b"ABABBAABB");
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::FilterBroken]);
}

// ---------------------------------------------------------------------
// FlateDecode (section 7.4.4)
// ---------------------------------------------------------------------

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (with the
/// zlib header of RFC 1950, without it). Oracle: reference
/// implementation: Python 3's `zlib.compress(b"Hello, PDF!", 9)` and a
/// raw `zlib.compressobj(9, zlib.DEFLATED, -15)` gave the bytes.
#[test]
fn deflate_data_inflates_with_or_without_its_zlib_header() {
    let wrapped = [
        120, 218, 243, 72, 205, 201, 201, 215, 81, 8, 112, 113, 83, 4, 0, 21, 171, 3, 60,
    ];
    let raw = [243, 72, 205, 201, 201, 215, 81, 8, 112, 113, 83, 4, 0];
    for data in [&wrapped[..], &raw[..]] {
        let (decoded, codes) = decode("/Filter /FlateDecode", data);
        assert_eq!(decoded.bytes(), b"Hello, PDF!");
        assert!(decoded.is_complete());
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: fault injection (references to 20
/// bytes before the stream's start). Oracle: reference implementation:
/// Python 3's zlib compressed `20 zero bytes + "PDF"` raw with a preset
/// dictionary of 64 zeros (`zlib.compressobj(9, zlib.DEFLATED, -15,
/// zdict=bytes(64))`), and inflated it back with that dictionary; the
/// window of zeros reads what lies before the start as zeros.
#[test]
fn references_before_the_start_read_as_zeros() {
    let (decoded, codes) = decode("/Filter /Fl", &[195, 6, 2, 92, 220, 0]);
    assert_eq!(decoded.bytes(), [&[0_u8; 20][..], b"PDF"].concat());
    assert!(decoded.is_complete());
    assert_eq!(codes, []);
}

/// Verifies: REQ-PDF-7. Technique: fault injection (the first half of a
/// zlib stream). Oracle: reference implementation: Python 3's
/// `zlib.compress(text, 9)` of 200 lines `line <n> of a content stream
/// that Flate compresses`, cut to its first 279 bytes (fixture
/// `flate-cut.bin`, produced for this test), which
/// `zlib.decompressobj().decompress` inflates to the text's first 4,545
/// bytes.
#[test]
fn a_cut_stream_keeps_what_it_inflated_and_says_the_cut() {
    let text: Vec<u8> = (0..200)
        .flat_map(|line| {
            format!("line {line} of a content stream that Flate compresses\n").into_bytes()
        })
        .collect();
    let cut = std::fs::read("tests/fixtures/filters/flate-cut.bin").expect("the fixture");
    let (decoded, codes) = decode("/Filter /FlateDecode", &cut);
    assert_eq!(decoded.bytes(), &text[..4545]);
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::FilterBroken]);
}

/// Verifies: REQ-PDF-7. Technique: syntax testing (a reserved block type;
/// no data at all). Oracle: specification (RFC 1951 section 3.2.3: block
/// type 3 is an error; deflate data ends with its last block).
#[test]
fn data_that_is_no_deflate_breaks_with_nothing_decoded() {
    for data in [&[0xff, 0xff, 0xff][..], &[]] {
        let (decoded, codes) = decode("/Filter /FlateDecode", data);
        assert_eq!(decoded.bytes(), b"");
        assert!(!decoded.is_complete());
        assert_eq!(codes, [Code::FilterBroken]);
    }
}

/// Verifies: REQ-PDF-5, REQ-PDF-7. Technique: fault injection (a block of
/// the reserved type 3 after whole blocks). Oracle: reference
/// implementation: Python 3's `zlib.compressobj(9)` of 200 lines `line <n>
/// of a content stream that Flate compresses`, flushed with
/// `Z_SYNC_FLUSH` and followed by the byte 0x07, a last block of type 3
/// (fixture `flate-broken-after-blocks.bin`, produced for this test), whose
/// blocks before the break `zlib.decompressobj().decompress` inflates to
/// the whole text and whose break it refuses: what was inflated before the
/// break stands.
#[test]
fn a_stream_broken_after_its_blocks_keeps_what_they_inflated() {
    let text: Vec<u8> = (0..200)
        .flat_map(|line| {
            format!("line {line} of a content stream that Flate compresses\n").into_bytes()
        })
        .collect();
    let broken =
        std::fs::read("tests/fixtures/filters/flate-broken-after-blocks.bin").expect("the fixture");
    let (decoded, codes) = decode("/Filter /FlateDecode", &broken);
    assert_eq!(decoded.bytes(), text);
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::FilterBroken]);
}

// ---------------------------------------------------------------------
// RunLengthDecode (section 7.4.5)
// ---------------------------------------------------------------------

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (literal
/// runs of 1 and 128 bytes, repeats of 2 and 128, the end code, a
/// missing end code). Oracle: specification (ISO 32000-2 section 7.4.5:
/// a length 0 to 127 copies length + 1 bytes, 129 to 255 repeats the
/// next byte 257 - length times, 128 ends the data).
#[test]
fn runs_decode_to_their_bytes_up_to_the_end_code() {
    let literal: Vec<u8> = (0..128).collect();
    for (data, expected) in [
        (vec![0, b'a', 255, b'b', 128], b"abb".to_vec()),
        (
            vec![2, b'a', b'b', b'c', 254, b'x', 128, 0, b'z'],
            b"abcxxx".to_vec(),
        ),
        (
            [&[127][..], &literal, &[129, 7]].concat(),
            [literal.clone(), vec![7; 128]].concat(),
        ),
        (vec![1, b'h', b'i'], b"hi".to_vec()),
    ] {
        let (decoded, codes) = decode("/Filter /RunLengthDecode", &data);
        assert_eq!(decoded.bytes(), expected);
        assert!(decoded.is_complete());
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: boundary value analysis (data cut
/// inside a literal run, and after a repeat's length byte). Oracle:
/// specification (section 7.4.5) with `PDFBox`'s reading of cut data
/// (PDFBOX-3990): the bytes that are there are copied, nothing more.
#[test]
fn a_run_cut_short_keeps_the_bytes_that_are_there() {
    for (data, expected) in [(&[5, b'a', b'b'][..], &b"ab"[..]), (&[0, b'a', 200], b"a")] {
        let (decoded, codes) = decode("/Filter /RL", data);
        assert_eq!(decoded.bytes(), expected);
        assert_eq!(codes, []);
    }
}

// ---------------------------------------------------------------------
// BrotliDecode (the PDF Association's extension)
// ---------------------------------------------------------------------

/// Verifies: REQ-PDF-7. Technique: golden comparison. Oracle: reference
/// implementation: the google/brotli repository's test data
/// (`tests/testdata/ukkonooa.compressed` and `ukkonooa`, fetched from
/// raw.githubusercontent.com/google/brotli/master on 2026-12-23; MIT
/// licence, "Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors"),
/// stored as fixtures `brotli-ukkonooa.compressed` and `brotli-ukkonooa`.
#[test]
fn the_brotli_test_data_decodes_to_its_original() {
    let compressed =
        std::fs::read("tests/fixtures/filters/brotli-ukkonooa.compressed").expect("the fixture");
    let original = std::fs::read("tests/fixtures/filters/brotli-ukkonooa").expect("the fixture");
    let (decoded, codes) = decode("/Filter /BrotliDecode", &compressed);
    assert_eq!(decoded.bytes(), original);
    assert!(decoded.is_complete());
    assert_eq!(codes, []);
}

/// Python 3's `brotli.compress(bytes(200000), quality=11)`: 14 bytes.
const BROTLI_ZEROS: [u8; 14] = [91, 63, 13, 131, 127, 2, 32, 30, 11, 4, 242, 9, 6, 0];

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (an output
/// of many steps of the decoder). Oracle: reference implementation:
/// Python 3's `brotli` module (Debian's python3-brotli, Google's C
/// library) compressed 200,000 zero bytes to [`BROTLI_ZEROS`] and
/// decompresses them back.
#[test]
fn a_brotli_stream_of_many_steps_decodes_whole() {
    let (decoded, codes) = decode("/Filter /BrotliDecode", &BROTLI_ZEROS);
    assert_eq!(decoded.bytes(), vec![0; 200_000]);
    assert!(decoded.is_complete());
    assert_eq!(codes, []);
}

/// Verifies: REQ-PDF-7. Technique: syntax testing (the data cut in half;
/// the window bits of "large window" Brotli; bytes that are no Brotli).
/// Oracle: specification (RFC 7932 section 9.1: window sizes 10 to 24
/// bits; the stream ends with its last meta-block); the PDF Association's
/// extension names RFC 7932's format, so the large-window variant is
/// refused.
#[test]
fn data_that_is_not_rfc_7932_brotli_breaks() {
    let compressed =
        std::fs::read("tests/fixtures/filters/brotli-ukkonooa.compressed").expect("the fixture");
    let original = std::fs::read("tests/fixtures/filters/brotli-ukkonooa").expect("the fixture");
    let (decoded, codes) = decode("/Filter /BrotliDecode", &compressed[..34]);
    assert!(original.starts_with(decoded.bytes()));
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::FilterBroken]);
    for data in [&[0x11, 0x00, 0x00, 0x00][..], &[0xff; 8]] {
        let (decoded, codes) = decode("/Filter /BrotliDecode", data);
        assert_eq!(decoded.bytes(), b"");
        assert_eq!(codes, [Code::FilterBroken]);
    }
}

/// Verifies: REQ-PDF-7. Technique: golden comparison (Brotli images whose
/// rows carry predictors, each beside a Flate twin of the same image).
/// Oracle: specification (the PDF Association's `BrotliDecode` takes
/// `FlateDecode`'s `/DecodeParms`; PNG Up and TIFF predictor 2 worked by
/// hand on the decoded rows) and the file's own Flate twins of the same
/// images. Fixture `issue22486.pdf` from pdf.js's test suite
/// (`test/pdfs/issue22486.pdf`, Apache-2.0).
#[test]
fn brotli_images_with_predictors_decode_to_the_colours_of_their_flate_twins() {
    let file = std::fs::read("tests/fixtures/filters/issue22486.pdf").expect("the fixture");
    let document = Document::read(file, context()).expect("the file opens");
    // Red, green; blue, yellow.
    let expected = [255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0];
    for number in [5, 6, 7, 8] {
        let decoded = stream(&document, number).decode(document.context(), None);
        assert_eq!(decoded.bytes(), expected, "object {number}");
        assert!(decoded.is_complete());
    }
    assert_eq!(codes(&document), []);
}

// ---------------------------------------------------------------------
// Predictors (section 7.4.4.4)
// ---------------------------------------------------------------------

/// The stream `rows` deflated, with a predictor's `parameters`.
fn predicted(parameters: &str, rows: &[u8]) -> (Decoded, Vec<Code>) {
    decode(
        &format!("/Filter /FlateDecode /DecodeParms << {parameters} >>"),
        &deflated(rows),
    )
}

/// Verifies: REQ-PDF-7. Technique: decision table (each PNG filter type,
/// one per row, 2 bytes a pixel). Oracle: specification (PNG
/// specification, third edition, sections 9.2-9.4), worked by hand:
/// None [10 20 30 40]; Sub [5 6 7 8] -> [5 6 12 14]; Up [1 2 250 251]
/// over it -> [6 8 6 9]; Average [4 4 4 4] -> [7 8 10 12]; Paeth
/// [1 1 1 1] -> [8 9 11 13].
#[test]
fn each_png_filter_type_is_undone_row_by_row() {
    let rows = [
        0, 10, 20, 30, 40, //
        1, 5, 6, 7, 8, //
        2, 1, 2, 250, 251, //
        3, 4, 4, 4, 4, //
        4, 1, 1, 1, 1,
    ];
    let expected = [
        10, 20, 30, 40, 5, 6, 12, 14, 6, 8, 6, 9, 7, 8, 10, 12, 8, 9, 11, 13,
    ];
    for predictor in 10..=15 {
        let parameters = format!("/Predictor {predictor} /Colors 2 /Columns 2");
        let (decoded, codes) = predicted(&parameters, &rows);
        assert_eq!(decoded.bytes(), expected);
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: decision table (the Paeth predictor
/// choosing `b`, `c` and `a`, and its two ties: `b` before `c`, `a`
/// before `c`). Oracle: specification (PNG specification section 9.4:
/// of a, b, c the nearest to p = a + b - c, ties to a, then b), worked by
/// hand in the comments, one component of 8 bits, rows of 3 bytes.
#[test]
fn the_paeth_predictor_chooses_its_neighbour_as_the_png_specification_orders() {
    let rows = [
        0, 50, 10, 20, //
        // a 0 b 50 c 0: p 50, b -> 40 + 50 = 90.
        // a 90 b 10 c 50: p 50, c -> 5 + 50 = 55.
        // a 55 b 20 c 10: p 65, a -> 1 + 55 = 56.
        4, 40, 5, 1, //
        0, 50, 30, 0, //
        // a 0 b 50 c 0: b -> 10 + 50 = 60.
        // a 60 b 30 c 50: p 40, pa 20 pb 10 pc 10: b before c -> 1 + 30 = 31.
        // a 31 b 0 c 30: p 1, b -> 0.
        4, 10, 1, 0, //
        0, 50, 40, 0, //
        // a 0 b 50 c 0: b -> 20 + 50 = 70.
        // a 70 b 40 c 50: p 60, pa 10 pb 20 pc 10: a before c -> 2 + 70 = 72.
        // a 72 b 0 c 40: p 32, pa 40 pb 32 pc 8: c -> 40.
        4, 20, 2, 0, //
    ];
    let (decoded, codes) = predicted("/Predictor 14 /Columns 3", &rows);
    assert_eq!(
        decoded.bytes(),
        [
            50, 10, 20, 90, 55, 56, 50, 30, 0, 60, 31, 0, 50, 40, 0, 70, 72, 40
        ]
    );
    assert_eq!(codes, []);
}

/// Verifies: REQ-PDF-7. Technique: partition (a filter type outside 0 to 4;
/// a last row cut short). Oracle: specification (PNG section 9.2 defines
/// types 0 to 4 only; a row of another type is left as stored, so that the
/// rows after it are still undone), the cut row undone as far as it goes,
/// and both said.
#[test]
fn an_unknown_png_filter_type_leaves_its_row_and_a_cut_row_is_undone_in_part() {
    let rows = [5, 1, 2, 3, 1, 1, 1];
    let (decoded, codes) = predicted("/Predictor 15 /Columns 3", &rows);
    assert_eq!(decoded.bytes(), [1, 2, 3, 1, 2]);
    assert_eq!(
        codes,
        [Code::PredictorRowShort, Code::PredictorRowTypeUnknown]
    );
}

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (8 bits, three
/// components, two rows each starting afresh). Oracle: specification
/// (TIFF 6.0 section 14: each component the difference from the same
/// component of the pixel to its left), worked by hand.
#[test]
fn tiff_differencing_at_eight_bits_is_undone_per_component_and_row() {
    let rows = [255, 0, 0, 1, 255, 0, 0, 0, 255, 255, 255, 1];
    let (decoded, codes) = predicted("/Predictor 2 /Colors 3 /Columns 2", &rows);
    assert_eq!(
        decoded.bytes(),
        [255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0]
    );
    assert_eq!(codes, []);
}

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (16, 4, 2 and
/// 1 bits a component, with padding bits at the end of a row). Oracle:
/// specification (TIFF 6.0 section 14, the sums modulo 2^bits; ISO
/// 32000-2 section 7.4.4.4: rows padded to whole bytes), worked by hand:
/// 16 bits [0001 FFFF 0002] -> [0001 0000 0002]; 4 bits 3 F 2 | 7 ->
/// 3 2 4 | 7; 2 bits (1,2) (3,3) (1,0) | 11 -> (1,2) (0,1) (1,1) | 11;
/// 1 bit 1001100011 | 101010 -> 1110111101 | 101010.
#[test]
fn tiff_differencing_below_and_above_a_byte_keeps_the_padding() {
    for (parameters, rows, expected) in [
        (
            "/Predictor 2 /BitsPerComponent 16 /Columns 3",
            vec![0x00, 0x01, 0xff, 0xff, 0x00, 0x02],
            vec![0x00, 0x01, 0x00, 0x00, 0x00, 0x02],
        ),
        (
            "/Predictor 2 /BitsPerComponent 4 /Columns 3",
            vec![0x3f, 0x27],
            vec![0x32, 0x47],
        ),
        (
            "/Predictor 2 /BitsPerComponent 2 /Colors 2 /Columns 3",
            vec![0x6f, 0x4f],
            vec![0x61, 0x5f],
        ),
        (
            "/Predictor 2 /BitsPerComponent 1 /Columns 10",
            vec![0x98, 0xea],
            vec![0xef, 0x6a],
        ),
    ] {
        let (decoded, codes) = predicted(parameters, &rows);
        assert_eq!(decoded.bytes(), expected, "{parameters}");
        assert_eq!(codes, []);
    }
}

/// Verifies: REQ-PDF-7. Technique: boundary value analysis (`/Colors` 0
/// and -1, `/Columns` 0, `/BitsPerComponent` 3, `/Predictor` 3, a row
/// length past the machine's word, a name where a number belongs).
/// Oracle: specification (section 7.4.4.4's ranges); data out of range is
/// left as decoded, and the diagnostic says so.
#[test]
fn parameters_out_of_range_leave_the_data_as_decoded() {
    let rows = [1, 2, 3, 4];
    for parameters in [
        "/Predictor 2 /Colors 0",
        "/Predictor 12 /Colors -1",
        "/Predictor 2 /Columns 0",
        "/Predictor 2 /BitsPerComponent 3",
        "/Predictor 3",
        "/Predictor 12 /Colors 4 /Columns 4611686018427387904",
        "/Predictor /Up",
    ] {
        let (decoded, codes) = predicted(parameters, &rows);
        assert_eq!(decoded.bytes(), rows, "{parameters}");
        assert_eq!(codes, [Code::PredictorBroken], "{parameters}");
    }
}

/// Verifies: REQ-PDF-7. Technique: decision table (a predictor named for
/// a filter that has none, and `/Predictor 1`). Oracle: specification
/// (section 7.4.4.4: predictors belong to LZW and Flate, and `BrotliDecode`
/// takes Flate's parameters; 1 is no prediction).
#[test]
fn a_predictor_applies_to_lzw_flate_and_brotli_alone() {
    let (decoded, codes) = decode("/Filter /AHx /DecodeParms << /Predictor 2 >>", b"0102>");
    assert_eq!(decoded.bytes(), [1, 2]);
    assert_eq!(codes, []);
    let (decoded, codes) = predicted("/Predictor 1 /Colors 3", &[1, 2]);
    assert_eq!(decoded.bytes(), [1, 2]);
    assert_eq!(codes, []);
    let (decoded, _) = decode(
        "/Filter /LZWDecode /DecodeParms << /Predictor 2 /Columns 2 >>",
        &lzw(&[1, 2], true, true),
    );
    assert_eq!(decoded.bytes(), [1, 3]);
}

// ---------------------------------------------------------------------
// The chain, the budget and the codec
// ---------------------------------------------------------------------

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (each name
/// and its abbreviation, and a name of no filter). Oracle: specification
/// (ISO 32000-2 Table 6 and section 8.9.7's abbreviations).
#[test]
fn each_filter_is_recognised_by_its_name_and_abbreviation() {
    for (names, filter) in [
        (&["ASCIIHexDecode", "AHx"][..], Filter::AsciiHex),
        (&["ASCII85Decode", "A85"], Filter::Ascii85),
        (&["LZWDecode", "LZW"], Filter::Lzw),
        (&["FlateDecode", "Fl"], Filter::Flate),
        (&["RunLengthDecode", "RL"], Filter::RunLength),
        (&["BrotliDecode"], Filter::Brotli),
        (
            &["CCITTFaxDecode", "CCF"],
            Filter::Image(ImageFilter::CcittFax),
        ),
        (&["JBIG2Decode"], Filter::Image(ImageFilter::Jbig2)),
        (&["DCTDecode", "DCT"], Filter::Image(ImageFilter::Dct)),
        (&["JPXDecode"], Filter::Image(ImageFilter::Jpx)),
        (&["Crypt"], Filter::Crypt),
    ] {
        for name in names {
            assert_eq!(Filter::from_name(name.as_bytes()), Some(filter), "{name}");
        }
    }
    assert_eq!(Filter::from_name(b"Bogus"), None);
}

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (two filters
/// in a chain with their own parameters; `Crypt` as the identity).
/// Oracle: specification (section 7.3.8.2: the filters apply in the
/// order named, each with the parameters at its place).
#[test]
fn a_chain_runs_its_filters_in_order_each_with_its_parameters() {
    let inner = deflated(&[0, 1, 2, 3]);
    let data = format!("{}>", atomos_hexadecimal::encode(&inner));
    let (decoded, codes) = decode(
        "/Filter [/Crypt /AHx /Fl] /DecodeParms [null null << /Predictor 12 /Columns 3 >>]",
        data.as_bytes(),
    );
    // One row [1 2 3] whose type 0 leaves it.
    assert_eq!(decoded.bytes(), [1, 2, 3]);
    assert!(decoded.is_complete());
    assert!(decoded.reserved() >= 3);
    assert_eq!(decoded.into_bytes(), [1, 2, 3]);
    assert_eq!(codes, []);
    let (decoded, codes) = decode("/Filter /Crypt", b"as it is");
    assert_eq!(decoded.bytes(), b"as it is");
    assert!(decoded.is_complete());
    assert_eq!(codes, []);
}

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (a filter
/// that breaks first in a chain). Oracle: specification (section 7.3.8.2
/// chains filters); a broken filter's output stands and the filters
/// after it do not run.
#[test]
fn a_broken_filter_stops_the_chain_with_what_it_decoded() {
    let (decoded, codes) = decode("/Filter [/AHx /Fl]", b"41 42 X");
    assert_eq!(decoded.bytes(), b"AB");
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::FilterBroken]);
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (a Flate
/// stream inflating to exactly its stream's limit, and to one byte
/// more). Oracle: invariant (the stream's limit, here a floor of
/// 100,000 bytes, bounds the output; a decompression bomb stops at it,
/// with what it inflated).
#[test]
fn a_stream_inflating_one_byte_past_its_limit_stops_exactly_at_it() {
    let limit = 100_000;
    let (context, _) = bounded(u64::MAX, 100_000);
    let (decoded, codes) = decode_with(
        &context,
        "/Filter /FlateDecode",
        &deflated(&vec![7; limit]),
        None,
    );
    assert_eq!(decoded.bytes().len(), limit);
    assert!(decoded.is_complete());
    assert_eq!(codes, []);
    let (context, _) = bounded(u64::MAX, 100_000);
    let (decoded, codes) = decode_with(
        &context,
        "/Filter /FlateDecode",
        &deflated(&vec![7; limit + 1]),
        None,
    );
    assert_eq!(decoded.bytes(), vec![7; limit]);
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::BudgetExhausted]);
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (a run filling
/// exactly a stream's limit of 10 bytes, and one byte more). Oracle:
/// invariant (the limit bounds the output, every byte up to it given).
#[test]
fn a_run_filling_its_limit_passes_and_one_byte_more_stops() {
    let (context, _) = bounded(u64::MAX, 10);
    let (decoded, codes) = decode_with(&context, "/Filter /RL", &[247, b'x', 128], None);
    assert_eq!(decoded.bytes(), [b'x'; 10]);
    assert_eq!(codes, []);
    let (context, _) = bounded(u64::MAX, 10);
    let (decoded, codes) = decode_with(&context, "/Filter /RL", &[246, b'x', 128], None);
    assert_eq!(decoded.bytes(), b"");
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::BudgetExhausted]);
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (a document
/// budget of 80,000 bytes beneath a stream limit of 100,000). Oracle:
/// invariant (the document's budget holds every stream: the stream
/// stops at the document's 80,000 bytes, less the list of its filters
/// held while it decodes -- room for sixteen at first, as every list
/// begins -- and gives them back when it is dropped).
#[test]
fn a_document_budget_below_the_stream_limit_stops_the_stream_at_it() {
    let (context, budget) = bounded(80_000, 100_000);
    let (decoded, codes) = decode_with(
        &context,
        "/Filter /FlateDecode",
        &deflated(&vec![1; 200_000]),
        None,
    );
    let room = 80_000 - 16 * size_of::<(Filter, Dictionary<'_>)>();
    assert_eq!(decoded.bytes(), vec![1; room]);
    assert_eq!(decoded.reserved(), u64::try_from(room).expect("small"));
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::BudgetExhausted]);
    drop(decoded);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-5. Technique: boundary value analysis (Brotli's
/// 14 bytes of 200,000 zeros, [`BROTLI_ZEROS`], under a limit of
/// 100,000, and under a document budget one byte short of the memory its
/// window names; LZW's table and Brotli's tables under a document budget
/// of 1,000 bytes; a stream with no filter under a budget smaller than
/// itself). Oracle: invariant (no output and no table past the budget;
/// the refusal said, a decoder's own memory as what it is).
#[test]
fn budgets_refuse_brotli_bombs_decoder_tables_and_copies() {
    let (context, _) = bounded(u64::MAX, 100_000);
    let (decoded, codes) = decode_with(&context, "/Filter /BrotliDecode", &BROTLI_ZEROS, None);
    assert_eq!(
        decoded.bytes(),
        vec![0; 100_000],
        "the output stops at the stream's limit"
    );
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::BudgetExhausted]);
    // The document's budget holds the list of the stream's filters and the
    // decoder's memory, then the output: one byte short of the first two,
    // the stream is refused before a byte is decoded; with room for all,
    // it stops at the stream's limit as before.
    let held = brotli_memory(&BROTLI_ZEROS)
        + u64::try_from(16 * size_of::<(Filter, Dictionary<'_>)>()).expect("small");
    let (context, budget) = bounded(held - 1, 100_000);
    let (decoded, codes) = decode_with(&context, "/Filter /BrotliDecode", &BROTLI_ZEROS, None);
    assert_eq!(
        decoded.bytes(),
        b"",
        "nothing is decoded before the window is reserved"
    );
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::DecoderMemoryRefused]);
    drop(decoded);
    assert_eq!(
        budget.drawn(Resource::Bytes),
        0,
        "the refused reservation holds nothing"
    );
    let (context, _) = bounded(held + 100_000, 100_000);
    let (decoded, codes) = decode_with(&context, "/Filter /BrotliDecode", &BROTLI_ZEROS, None);
    assert_eq!(decoded.bytes(), vec![0; 100_000]);
    assert_eq!(codes, [Code::BudgetExhausted]);
    let compressed =
        std::fs::read("tests/fixtures/filters/brotli-ukkonooa.compressed").expect("the fixture");
    for (dictionary, data, refused) in [
        (
            "/Filter /BrotliDecode",
            &compressed[..],
            Code::DecoderMemoryRefused,
        ),
        (
            "/Filter /LZWDecode",
            &lzw(b"text", true, true)[..],
            Code::DecoderMemoryRefused,
        ),
        ("", &[0; 2_000][..], Code::BudgetExhausted),
    ] {
        let (context, _) = bounded(1_000, 1 << 20);
        let (decoded, codes) = decode_with(&context, dictionary, data, None);
        assert_eq!(decoded.bytes(), b"", "{dictionary}");
        assert!(!decoded.is_complete());
        assert_eq!(codes, [refused], "{dictionary}");
    }
}

/// Verifies: REQ-PDF-7. Technique: equivalence partitioning (a name of no
/// filter; data in an external file). Oracle: specification (section
/// 7.3.8.2: `/F` names a file holding the data, which is not read); the
/// data stay as the file holds them, and the diagnostics say why.
#[test]
fn unknown_filters_and_external_files_leave_the_data_as_held() {
    let (decoded, codes) = decode("/Filter /Bogus", b"held");
    assert_eq!(decoded.bytes(), b"held");
    assert_eq!(codes, [Code::FilterUnknown]);
    let (decoded, codes) = decode("/F (data.bin) /Filter /AHx", b"4142>");
    assert_eq!(decoded.bytes(), b"4142>");
    assert!(!decoded.is_complete());
    assert_eq!(codes, [Code::ExternalStream]);
}

/// What the test codec does.
#[derive(Default)]
enum Behaviour {
    /// Reverses the data as one row of 8-bit grey samples, reserving its
    /// bytes.
    #[default]
    Reverse,
    /// Reverses the data and says that it broke after its first half.
    Partial,
    /// Refuses the data, for the condition it holds, before any row.
    Refused(ImageRefusal),
    /// Asks the budget for everything, which it refuses.
    Refuse,
    /// Makes its request stale, then stops as a stale request does.
    StaleThenStop(Cancellation),
}

/// An image codec for tests.
#[derive(Default)]
struct Reversing {
    /// The filters it was called for, in order.
    calls: RefCell<Vec<ImageFilter>>,
    behaviour: Behaviour,
}

impl ImageCodec for Reversing {
    fn decode(
        &self,
        filter: ImageFilter,
        data: &[u8],
        _params: &Dictionary<'_>,
        budget: &Budget,
    ) -> Result<DecodedImage, ImageRefusal> {
        self.calls.borrow_mut().push(filter);
        let mut asked = u64::try_from(data.len()).expect("small");
        match &self.behaviour {
            Behaviour::Reverse | Behaviour::Partial => {}
            Behaviour::Refused(refusal) => return Err(*refusal),
            Behaviour::Refuse => asked = u64::MAX,
            Behaviour::StaleThenStop(cancellation) => {
                cancellation.advance();
                budget.check()?;
            }
        }
        let reservation = budget.reserve(asked)?;
        Ok(DecodedImage {
            samples: data.iter().rev().copied().collect(),
            reservation,
            description: ImageDescription {
                layout: SampleLayout {
                    width: u32::try_from(data.len()).expect("small"),
                    height: 1,
                    components: 1,
                    bits_per_component: 8,
                },
                alpha: None,
                colour: Some(EmbeddedColour::Grey),
            },
            complete: !matches!(self.behaviour, Behaviour::Partial),
        })
    }
}

/// Verifies: REQ-PDF-7. Technique: decision-table. Oracle: specification.
/// The rules: an image filter last, without a codec and with one; an image
/// filter before another filter, without a codec and with one. An image
/// filter is the last of a chain and is handed to the codec given, whose
/// image the decoded data is; without one, the encoded data and the
/// diagnostic that it was left encoded; an image filter before another
/// breaks the chain, its codec never asked.
#[test]
fn image_filters_go_to_the_codec_given_or_are_left_for_one() {
    let (decoded, codes) = decode("/Filter /DCTDecode", b"jpeg");
    assert_eq!(decoded.bytes(), b"jpeg");
    assert_eq!(decoded.pending_image(), Some(ImageFilter::Dct));
    assert_eq!(decoded.image(), None);
    assert!(decoded.is_complete());
    assert_eq!(codes, [Code::ImageLeftEncoded]);
    let (decoded, codes) = decode("/Filter [/AHx /JPXDecode]", b"6a7032>");
    assert_eq!(decoded.bytes(), b"jp2");
    assert_eq!(decoded.pending_image(), Some(ImageFilter::Jpx));
    assert_eq!(codes, [Code::ImageLeftEncoded]);
    let (decoded, codes) = decode("/Filter [/CCF /AHx]", b"4142>");
    assert_eq!(decoded.bytes(), b"4142>");
    assert!(!decoded.is_complete());
    assert_eq!(decoded.pending_image(), None);
    assert_eq!(codes, [Code::FilterBroken]);

    let reverser = Reversing::default();
    let (decoded, codes) = decode_with(
        &context(),
        "/Filter [/AHx /JBIG2Decode]",
        b"616263>",
        Some(&reverser),
    );
    assert_eq!(decoded.bytes(), b"cba");
    assert!(decoded.is_complete());
    assert_eq!(decoded.pending_image(), None);
    assert_eq!(
        decoded.image().map(|image| image.layout),
        Some(SampleLayout {
            width: 3,
            height: 1,
            components: 1,
            bits_per_component: 8,
        })
    );
    assert_eq!(*reverser.calls.borrow(), [ImageFilter::Jbig2]);
    assert_eq!(codes, []);

    let reverser = Reversing::default();
    let (decoded, codes) = decode_with(
        &context(),
        "/Filter [/DCTDecode /AHx]",
        b"14>",
        Some(&reverser),
    );
    assert_eq!(decoded.bytes(), b"14>");
    assert!(!decoded.is_complete());
    assert_eq!(decoded.image(), None);
    assert_eq!(*reverser.calls.borrow(), []);
    assert_eq!(codes, [Code::FilterBroken]);
}

/// A refusal's condition, made with the codec's sentence.
type RefusalCondition = fn(&'static str) -> ImageRefusal;

/// Verifies: REQ-PDF-7. Technique: partition. Oracle: specification.
/// The classes: a codec's image whole, ended or broken part of the way,
/// refused before any row for each condition a codec names. The codec
/// interface (an image ended part of the way keeps its rows and is said
/// as incomplete, its rows standing; one refused before any row leaves
/// no image and no data -- the data before the image filter given back,
/// never left where samples would be -- the filter it stopped at named,
/// and is said by its condition, no row decoded, the codec's sentence its
/// cause).
#[test]
fn a_codec_s_broken_image_is_kept_in_part_or_left_out_and_said() {
    let reverser = Reversing {
        behaviour: Behaviour::Partial,
        ..Reversing::default()
    };
    let (decoded, codes) = decode_with(&context(), "/Filter /DCT", b"jpeg", Some(&reverser));
    assert!(!decoded.is_complete());
    assert!(!decoded.is_exhausted());
    assert_eq!(codes, [Code::ImageIncomplete]);
    let image = decoded.into_image().expect("the codec's image");
    assert_eq!(image.samples, b"gepj");
    assert!(!image.complete);
    assert_eq!(image.reservation.bytes(), 4);
    assert_eq!(image.description.colour, Some(EmbeddedColour::Grey));

    let conditions: [(RefusalCondition, Code); 4] = [
        (ImageRefusal::Truncated, Code::ImageTruncated),
        (ImageRefusal::Malformed, Code::ImageMalformed),
        (ImageRefusal::Unsupported, Code::ImageUnsupported),
        (ImageRefusal::TooLarge, Code::ImageTooLarge),
    ];
    for (condition, code) in conditions {
        let refusal = condition("the codec's own sentence");
        let reverser = Reversing {
            behaviour: Behaviour::Refused(refusal),
            ..Reversing::default()
        };
        let refusing = context();
        let (decoded, codes) = decode_with(
            &refusing,
            "/Filter [/AHx /DCT]",
            b"6a706567>",
            Some(&reverser),
        );
        assert_eq!(decoded.bytes(), b"");
        assert_eq!(decoded.pending_image(), Some(ImageFilter::Dct));
        assert_eq!(refusing.budget().drawn(Resource::Bytes), 0);
        assert!(!decoded.is_complete());
        assert!(!decoded.is_exhausted());
        assert_eq!(codes, [code]);
        assert!(
            code.words()
                .ends_with("the image was refused, no row decoded")
        );
        // The codec's own sentence is the diagnostic's cause.
        let causes: Vec<_> = refusing
            .diagnostics()
            .kept()
            .iter()
            .map(|diagnostic| diagnostic.cause)
            .collect();
        assert_eq!(causes, [Some("the codec's own sentence")]);
        let left = decoded.into_image().expect_err("no image");
        assert_eq!(left.bytes(), b"");
    }
    assert!(
        Code::ImageIncomplete
            .words()
            .ends_with("it was decoded as far as they go, the rest filled")
    );
}

/// Verifies: REQ-PDF-5. Technique: fault-injection. Oracle: invariant.
/// A codec whose reservation the budget refuses (the refusal stops
/// the chain, leaves no data with the filter named, and is said).
#[test]
fn a_codec_refused_by_the_budget_stops_the_chain() {
    let reverser = Reversing {
        behaviour: Behaviour::Refuse,
        ..Reversing::default()
    };
    let refusing = context();
    let (decoded, codes) = decode_with(&refusing, "/Filter /DCT", b"jpeg", Some(&reverser));
    assert_eq!(decoded.bytes(), b"");
    assert_eq!(decoded.pending_image(), Some(ImageFilter::Dct));
    assert_eq!(refusing.budget().drawn(Resource::Bytes), 0);
    assert!(!decoded.is_complete());
    assert!(decoded.is_exhausted());
    assert_eq!(codes, [Code::BudgetExhausted]);
}

/// Verifies: REQ-PDF-5. Technique: boundary. Oracle: specification.
/// An image of 4 KiB from 4 encoded bytes, far past the ratio a filter's
/// output is held to, within the most bytes one stream decodes to, and one
/// of a byte past them, refused by its reservation before the codec
/// allocates it: an image's planes are bound by the stream's most bytes
/// and the document's budget, not by the ratio to its encoded bytes.
#[test]
fn an_image_is_held_to_the_stream_s_most_bytes_not_to_its_ratio() {
    let limits = Limits::DEFAULT.with_stream_ratio(1).with_stream_floor(0);
    let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), limits);
    let reverser = Widening { to: 4096 };
    let (decoded, codes) = decode_with(&context, "/Filter /DCT", b"jpeg", Some(&reverser));
    assert!(decoded.is_complete());
    assert_eq!(decoded.reserved(), 4096);
    assert_eq!(codes, []);

    let context = Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT);
    let past = Widening {
        to: usize::try_from(Limits::DEFAULT.stream_bytes() + 1).expect("a size of memory"),
    };
    let (decoded, codes) = decode_with(&context, "/Filter /DCT", b"jpeg", Some(&past));
    assert!(decoded.is_exhausted());
    assert_eq!(codes, [Code::BudgetExhausted]);
}

/// An image codec for tests that decodes any data to `to` bytes of grey.
struct Widening {
    to: usize,
}

impl ImageCodec for Widening {
    fn decode(
        &self,
        _filter: ImageFilter,
        _data: &[u8],
        _params: &Dictionary<'_>,
        budget: &Budget,
    ) -> Result<DecodedImage, ImageRefusal> {
        let reservation = budget.reserve(u64::try_from(self.to).expect("small"))?;
        Ok(DecodedImage {
            samples: vec![0; self.to],
            reservation,
            description: ImageDescription {
                layout: SampleLayout {
                    width: u32::try_from(self.to).expect("small"),
                    height: 1,
                    components: 1,
                    bits_per_component: 8,
                },
                alpha: None,
                colour: None,
            },
            complete: true,
        })
    }
}

/// Verifies: REQ-PDF-6. Technique: state-transition. Oracle: specification.
/// A request current when the file is opened, stale before the decode --
/// its filters a list, whose reading the stop ends, or one name, the chain
/// stopped before its first filter -- or made stale by the codec
/// (REQ-PDF-6: work stops at the next decode boundary; the request's stop
/// is no diagnostic of the document).
#[test]
fn a_stale_request_stops_the_chain_between_filters() {
    for filters in ["/Filter [/AHx /AHx]", "/Filter /AHx"] {
        let cancellation = Cancellation::new();
        let budget = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
        let document = Document::read(
            file_with_stream(filters, b"3431>"),
            Context::new(budget, Limits::DEFAULT),
        )
        .expect("the file opens");
        let held = stream(&document, 4);
        cancellation.advance();
        let decoded = held.decode(document.context(), None);
        assert_eq!(decoded.bytes(), b"3431>", "{filters}");
        assert!(!decoded.is_complete(), "{filters}");
        assert_eq!(codes(&document), [], "{filters}");
    }

    let cancellation = Cancellation::new();
    let budget = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
    let reverser = Reversing {
        behaviour: Behaviour::StaleThenStop(cancellation.clone()),
        ..Reversing::default()
    };
    let (decoded, codes) = decode_with(
        &Context::new(budget, Limits::DEFAULT),
        "/Filter /DCTDecode",
        b"jpeg",
        Some(&reverser),
    );
    assert!(!decoded.is_complete());
    assert!(!decoded.is_exhausted());
    assert_eq!(codes, []);
}

// ---------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------

/// The filters the budget property draws from, with their dictionaries.
const FILTERS: [&str; 7] = [
    "/Filter /AHx",
    "/Filter /A85",
    "/Filter /LZW",
    "/Filter /Fl",
    "/Filter /RL",
    "/Filter /BrotliDecode",
    "/Filter /Fl /DecodeParms << /Predictor 12 /Colors 3 /Columns 5 >>",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-7. Technique: property-based (metamorphic).
    /// Oracle: metamorphic relation (each encoder written here from its
    /// section of ISO 32000-2, and zlib's through atomos-archive-encoder,
    /// decodes back to its input).
    #[test]
    fn every_encoding_decodes_back_to_its_input(
        data in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        let hexadecimal = format!("{}>", atomos_hexadecimal::encode(&data));
        for (dictionary, encoded) in [
            ("/Filter /AHx", hexadecimal.into_bytes()),
            ("/Filter /A85", ascii85(&data)),
            ("/Filter /RL", run_length(&data)),
            ("/Filter /Fl", deflated(&data)),
            ("/Filter /LZW", lzw(&data, true, true)),
            ("/Filter /LZW /DecodeParms << /EarlyChange 0 >>", lzw(&data, false, true)),
        ] {
            let (decoded, codes) = decode(dictionary, &encoded);
            prop_assert_eq!(decoded.bytes(), &data[..], "{}", dictionary);
            prop_assert_eq!(codes, []);
        }
    }

    /// Verifies: REQ-PDF-9. Technique: property-based (invariant). Oracle:
    /// invariant (whatever the bytes and the filter, the decoded bytes
    /// and their reservation stay within the stream's limit and the
    /// document's budget, and every byte drawn is given back once the
    /// decoded data are dropped).
    #[test]
    fn no_input_decodes_past_its_budget(
        filter in 0..FILTERS.len(),
        data in prop::collection::vec(any::<u8>(), 0..512),
        document in 0_u64..200_000,
        floor in 0_u64..100_000,
    ) {
        let (context, budget) = bounded(document, floor);
        let limit = Limits::DEFAULT
            .with_stream_ratio(1)
            .with_stream_floor(floor)
            .stream_limit(data.len());
        let (decoded, _) = decode_with(&context, FILTERS[filter], &data, None);
        let length = u64::try_from(decoded.bytes().len()).expect("small");
        prop_assert!(length <= decoded.reserved());
        prop_assert!(decoded.reserved() <= limit.min(document));
        drop(decoded);
        prop_assert_eq!(budget.drawn(Resource::Bytes), 0);
    }
}

/// Verifies: REQ-PDF-7. Technique: partition (TIFF's and PNG's rows, the
/// last one cut short by the data; a PNG row naming a filter type of none
/// of 0 to 4). Oracle: specification (section 7.4.4.4 and the PNG
/// specification, section 9.2, the rows worked out by hand: a short row
/// is undone as far as it goes, an unknown type's row left as it is
/// stored, and each fallback said once).
#[test]
fn a_short_row_and_an_unknown_row_type_are_undone_as_far_as_they_go_and_said() {
    let (decoded, codes) = predicted(
        "/Predictor 2 /Colors 1 /BitsPerComponent 8 /Columns 3",
        &[1, 1, 1, 2, 2],
    );
    assert_eq!(decoded.bytes(), [1, 2, 3, 2, 4]);
    assert_eq!(codes, [Code::PredictorRowShort]);
    let (decoded, codes) = predicted("/Predictor 12 /Columns 3", &[2, 1, 1, 1, 2, 1, 1]);
    assert_eq!(decoded.bytes(), [1, 1, 1, 2, 2]);
    assert_eq!(codes, [Code::PredictorRowShort]);
    let (decoded, codes) = predicted("/Predictor 12 /Columns 3", &[7, 5, 6, 7, 1, 1, 1, 1]);
    assert_eq!(decoded.bytes(), [5, 6, 7, 1, 2, 3]);
    assert_eq!(codes, [Code::PredictorRowTypeUnknown]);
    let (decoded, codes) = predicted("/Predictor 12 /Columns 3", &[2, 1, 1, 1, 2, 1, 1, 1]);
    assert_eq!(decoded.bytes(), [1, 1, 1, 2, 2, 2]);
    assert_eq!(codes, []);
}
