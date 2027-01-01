// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The JBIG2 decoder held to two others (decision 0254, REQ-PDF-155):
//! jbig2dec, the decoder of Ghostscript and MuPDF, decodes every one of
//! the crate's streams, and poppler, whose decoder is xpdf's, the first
//! page of each put in a PDF file, as `JBIG2Decode` reads it (ISO 32000-2
//! 7.4.7); each page is held to the crate's own pixel for pixel. Both are
//! Debian's, pinned (decision 0077), and independent of the crate's
//! origin, hayro-jbig2, whose own expectations the crate's streams were
//! made by. Where a reference reads a stream otherwise, the stream is
//! named with the region it holds and the reason for the reading, and
//! held to that reading and, where both decode it, to the count of pixels
//! that part: a reading that changes on either side fails. The crate's
//! pages are held to their reference pictures by its other tests.
//!
//! The PDF file around a page is written here, the least ISO 32000-2's
//! section 7 asks of a file of one page drawing one image: atomos's own
//! writer is the PDF engine's, a crate above this one.

mod common;

use std::path::{Path, PathBuf};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::{END_OF_FILE, END_OF_PAGE, Picture, decode_file, limited, pixels, segments};

/// The crate's streams' directory.
fn streams() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/streams")
}

/// The names of the crate's streams, sorted.
fn names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(streams())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .map(|entry| {
            let entry = entry.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            entry.file_name().to_string_lossy().into_owned()
        })
        .filter_map(|name| name.strip_suffix(".jbig2").map(str::to_owned))
        .collect();
    names.sort();
    names
}

/// A place of the test's own (§5d rule 31).
fn place() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-jbig2-references-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What a decoder made of a stream: its pages, or its refusal.
type Decoded = Result<Vec<Picture>, String>;

/// The stream `name`'s pages as the crate decodes them, on a budget of a
/// gibibyte and 2^36 units of work, far past what any of them needs.
fn ours(name: &str) -> Decoded {
    let data = common::stream(name);
    decode_file(&data, &limited(1 << 30, 1 << 36))
        .map(|bitmaps| bitmaps.iter().map(pixels).collect())
        .map_err(|error| atomos_error::said(&error))
}

/// `program` of the pinned environment (decision 0077) run in `place`
/// with `arguments`: whether it succeeded, and what it said on standard
/// error -- or that it did not end within a program's bound, where it was
/// ended (jbig2dec 0.20 runs without end on two of the crate's streams,
/// each costing that bound).
fn asked(program: &str, place: &Path, arguments: &[&str]) -> (bool, String) {
    let words = atomos_testkit::oracle::words(program);
    match Run::new(&words[0])
        .args(&words[1..])
        .args(arguments)
        .current_dir(place)
        .timeout(Timeout::Start)
        .output()
    {
        Ok(output) => (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ),
        Err(error @ atomos_testkit::run::Error::TimedOut { .. }) => (
            false,
            format!("{program} did not end: {}", atomos_error::said(&error)),
        ),
        Err(error) => panic!("{program} {arguments:?}: {}", atomos_error::said(&error)),
    }
}

/// The pictures of the binary PBM file `bytes` (Netpbm's `P4`), one after
/// another as a program writes several pages into one, true for black.
fn portable_bitmaps(mut bytes: &[u8]) -> Vec<Picture> {
    let mut pictures = Vec::new();
    while let Some(rest) = bytes.strip_prefix(b"P4") {
        let mut fields = [0_usize; 2];
        let mut rest = rest;
        for field in &mut fields {
            loop {
                match rest.first() {
                    Some(b'#') => {
                        let end = rest.iter().position(|&byte| byte == b'\n');
                        rest = &rest[end.map_or(rest.len(), |end| end + 1)..];
                    }
                    Some(byte) if byte.is_ascii_whitespace() => rest = &rest[1..],
                    _ => break,
                }
            }
            let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
            *field = std::str::from_utf8(&rest[..digits])
                .ok()
                .and_then(|digits| digits.parse().ok())
                .expect("a PBM file's size");
            rest = &rest[digits..];
        }
        // One whitespace character ends the header.
        rest = &rest[1..];
        let [width, height] = fields;
        let stride = width.div_ceil(8);
        let picture = (0..height)
            .map(|y| {
                (0..width)
                    .map(|x| rest[y * stride + x / 8] & (0x80 >> (x % 8)) != 0)
                    .collect()
            })
            .collect();
        pictures.push(picture);
        bytes = &rest[stride * height..];
    }
    pictures
}

/// The stream `name`'s pages as jbig2dec decodes them: every page it
/// writes, whatever it said of the stream; its refusal where it writes
/// none. And what it said.
fn jbig2dec(place: &Path, name: &str) -> (Decoded, String) {
    let output = place.join(format!("{name}.pbm"));
    let input = streams().join(format!("{name}.jbig2"));
    let (_, said) = asked(
        "jbig2dec",
        place,
        &[
            "-t",
            "pbm",
            "-o",
            &output.to_string_lossy(),
            &input.to_string_lossy(),
        ],
    );
    let pages =
        std::fs::read(&output).map_or_else(|_| Vec::new(), |bytes| portable_bitmaps(&bytes));
    read_as(pages, said)
}

/// `pages` where a reference drew any, its refusal where it drew none,
/// and what it `said`.
fn read_as(pages: Vec<Picture>, said: String) -> (Decoded, String) {
    if pages.is_empty() {
        (Err(said.clone()), said)
    } else {
        (Ok(pages), said)
    }
}

/// How a reference's reading of a stream stands to the crate's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Every page of both, pixel for pixel.
    Equal,
    /// Both decode it, to pages that differ: the count of pixels that part
    /// (`parted`).
    Differs(usize),
    /// The crate decodes it, the reference refuses it.
    OursAlone,
    /// The reference decodes it, the crate refuses it.
    TheirsAlone,
    /// Both refuse it.
    Neither,
}

/// How `theirs` stands to `ours`.
fn reading(ours: &Decoded, theirs: &Decoded) -> Reading {
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => match parted(ours, theirs) {
            0 => Reading::Equal,
            pixels => Reading::Differs(pixels),
        },
        (Ok(_), Err(_)) => Reading::OursAlone,
        (Err(_), Ok(_)) => Reading::TheirsAlone,
        (Err(_), Err(_)) => Reading::Neither,
    }
}

/// How many pixels of `theirs` part from `ours`: those that differ where
/// two pages overlap, and every pixel of either outside the other, or of
/// a page the other has not; none where they are equal.
fn parted(ours: &[Picture], theirs: &[Picture]) -> usize {
    let area = |page: &Picture| page.iter().map(Vec::len).sum::<usize>();
    let mut parted = 0;
    for index in 0..ours.len().max(theirs.len()) {
        match (ours.get(index), theirs.get(index)) {
            (Some(our), Some(their)) => {
                let (mut overlap, mut differ) = (0, 0);
                for (our_row, their_row) in our.iter().zip(their) {
                    for (a, b) in our_row.iter().zip(their_row) {
                        overlap += 1;
                        differ += usize::from(a != b);
                    }
                }
                parted += differ + area(our) + area(their) - 2 * overlap;
            }
            (Some(page), None) | (None, Some(page)) => parted += area(page),
            (None, None) => {}
        }
    }
    parted
}

/// Where the first page of `theirs` differs from the first of `ours`: the
/// sizes, or the count of pixels that differ and the first row holding one.
fn difference(ours: &Decoded, theirs: &Decoded) -> String {
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => match (ours.first(), theirs.first()) {
            (Some(our), Some(their)) if ours.len() == theirs.len() => {
                let size = |page: &Picture| (page.first().map_or(0, Vec::len), page.len());
                if size(our) == size(their) {
                    let pixels = our
                        .iter()
                        .flatten()
                        .zip(their.iter().flatten())
                        .filter(|(a, b)| a != b)
                        .count();
                    let row = our.iter().zip(their).position(|(a, b)| a != b);
                    format!("{pixels} pixels differ, the first in row {row:?}")
                } else {
                    format!("sizes {:?} here, {:?} there", size(our), size(their))
                }
            }
            _ => format!("{} pages here, {} there", ours.len(), theirs.len()),
        },
        (Err(ours), Ok(_)) => format!("refused here: {}", first_line(ours)),
        (Ok(_), Err(theirs)) => format!("refused there: {}", first_line(theirs)),
        (Err(ours), Err(theirs)) => format!(
            "refused here: {}; there: {}",
            first_line(ours),
            first_line(theirs)
        ),
    }
}

/// What a reference said that names a fault -- its first line with an
/// error, a warning or a part it does not implement -- or its first.
fn remark(said: &str) -> String {
    let marked = said.lines().find(|line| {
        ["FATAL", "error", "Error", "NYI", "unhandled", "WARNING"]
            .iter()
            .any(|mark| line.contains(mark))
    });
    first_line(marked.unwrap_or(said))
}

/// The first line of what a decoder said, at most 160 characters of it.
fn first_line(said: &str) -> String {
    said.lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default()
        .chars()
        .take(160)
        .collect()
}

/// Every stream's reading by a reference -- each `(name, reading)` the
/// test expects, every other stream equal -- asserted, with the table of
/// the readings found where it is not; of the crate's pages the first
/// alone where the reference reads the first alone.
fn assert_readings(
    reference: &str,
    expected: &[(&str, Reading, &str)],
    first_alone: bool,
    read: impl Fn(&str, &Decoded) -> (Decoded, String),
) {
    let mut found = Vec::new();
    let mut unexpected = Vec::new();
    for name in names() {
        let mut ours = ours(&name);
        if let (Ok(pages), true) = (&mut ours, first_alone) {
            pages.truncate(1);
        }
        let (theirs, said) = read(&name, &ours);
        let found_reading = reading(&ours, &theirs);
        let wanted = expected
            .iter()
            .find(|(listed, _, _)| *listed == name)
            .map_or(Reading::Equal, |(_, reading, _)| *reading);
        if found_reading != Reading::Equal {
            found.push(format!(
                "(\"{name}\", Reading::{found_reading:?}), // {}; said: {}",
                difference(&ours, &theirs),
                remark(&said)
            ));
        }
        if found_reading != wanted {
            unexpected.push(format!(
                "{name}: {wanted:?} expected, {found_reading:?} found"
            ));
        }
    }
    let unknown: Vec<&str> = expected
        .iter()
        .map(|(name, _, _)| *name)
        .filter(|name| !streams().join(format!("{name}.jbig2")).exists())
        .collect();
    assert!(
        unexpected.is_empty() && unknown.is_empty(),
        "{reference}: {}\nno such stream: {unknown:?}\nevery reading that is not equal:\n{}",
        unexpected.join("\n"),
        found.join("\n")
    );
}

/// Why jbig2dec reads otherwise: an intermediate generic region refined on the page.
const INTERMEDIATE: &str = "an intermediate generic region refined on the page: jbig2dec 0.20 decodes no intermediate generic region ('unhandled segment type (NYI)') and leaves the page without it; poppler reads it as the crate does";

/// Why jbig2dec reads otherwise: the extended template.
const EXTENDED: &str = "the extended template of 12 adaptive pixels (EXTTEMPLATE, T.88's amendment): jbig2dec 0.20 refuses the file ('12 adaptive template pixels (NYI)')";

/// Why jbig2dec reads otherwise: retained coding contexts.
const RETAINED: &str = "a symbol dictionary that uses the coding contexts an earlier one retained: jbig2dec 0.20 does not ('bitmap coding context as retained (NYI)') and loses the dictionary's symbols";

/// Why jbig2dec reads otherwise: custom Huffman tables, and refinement under Huffman coding.
const HUFFMAN: &str = "symbols or a text region under custom Huffman tables, or refinement under Huffman coding: jbig2dec 0.20 stops in its table ('ran off the end of the entries table', 'unpopulated huffman table entry', 'segment too short') and leaves the page without the region; poppler decodes the region, parting from the crate on it (its list)";

/// Why jbig2dec reads otherwise: patterns wider than 127 pixels.
const OUT_OF_FIELD: &str = "a pattern dictionary of patterns wider than 127 pixels, whose collective bitmap's adaptive pixel lies at -HDPW (T.88's pattern dictionary decoding sets it, the stream states none): jbig2dec 0.20 refuses it as 'out of field'; poppler reads it as the crate does";

/// Why jbig2dec reads otherwise: a refinement over an earlier region.
const REFERENCE: &str = "a refinement region over a region decoded before it: jbig2dec 0.20 finds no reference ('failed to find reference bitmap') and leaves it; poppler reads it as the crate does";

/// Why poppler reads a text region otherwise.
const TEXT_REGION: &str = "a text region: poppler draws each symbol instance placed at S = -17 one pixel to the right, as if at -16 (its page of `symbol` is the crate's with that one change, measured 2026-12-29), where T.88 6.4.5 step 3 c) viii) places the instance's corner at SBREG[SI, TI] and leaves the part outside the region off: poppler's reading; jbig2dec decodes it as the crate does";

/// Why poppler reads a text region otherwise where jbig2dec reads the
/// stream otherwise for a reason of its own.
const TEXT_REGION_ELSEWHERE: &str = "a text region: as TEXT_REGION, poppler's page here being its page of `symbol` pixel for pixel, where jbig2dec decodes `symbol` as the crate does and reads this stream otherwise for a reason of its own (its list): poppler's reading";

/// Why poppler reads a text region of symbols coded by MMR otherwise.
const TEXT_REGION_MMR: &str = "a text region of symbols from a Huffman dictionary, whose height class collective bitmaps are coded by MMR: poppler draws an instance placed at S = -17 one pixel to the right, as on every text region (T.88 6.4.5 step 3 c) viii), TEXT_REGION), and blackens pixels of a symbol's bottom row where libtiff's T.6 decoder decodes the collective bitmap white, as the crate does (T.88 6.5.9 step 4 and 6.2.6; measured 2026-12-29 on the bitmaps of six of these streams), the difference carried on where instances are combined by XOR or a symbol is refined from it; poppler's page of the same symbols stored uncompressed (`huffman_uncompressed_symbols`) has the first difference alone: poppler's reading";

/// Why jbig2dec reads an intermediate region refined with typical
/// prediction otherwise.
const TPGRON_INTERMEDIATE: &str = "an intermediate generic region refined with typical prediction (TPGRON): jbig2dec 0.20 decodes no intermediate generic region ('unhandled segment type (NYI)') and leaves the page without it; poppler reads TPGRON otherwise (its list)";

/// Why poppler reads a refinement with typical prediction otherwise.
const TPGRON_POPPLER: &str = "a refinement with typical prediction (TPGRON): poppler parts from the crate from the region's first row on and decodes noise (some 5,000 pixels), where it reads the same refinements without TPGRON as the crate (`refine_template0`, `refine_template1`); the crate decodes the encoder's picture exactly, its SLTP decision in the reused context of T.88 Figures 14 and 15 (the reference's centre pixel alone 1) and its typically predicted pixels those whose 3 by 3 reference neighbourhood of Figure 16 is of one colour (T.88 6.3.5.6 steps 3 b) and 3 d)): poppler's reading; jbig2dec decodes no intermediate region (its list)";

/// The streams jbig2dec 0.20 reads otherwise than the crate -- `(stream,
/// reading, why)` -- each with the region it holds, what jbig2dec said of
/// it, and poppler's reading where it is the third: a part jbig2dec does
/// not implement, a stream out of the standard by design that the crate
/// reads leniently or refuses, or a reading T.88's text decides, its
/// paragraph named (judged 2026-12-29 against T.88 (08/2018)).
const JBIG2DEC_READS_OTHERWISE: &[(&str, Reading, &str)] = &[
    (
        "composite_and_xnor_refine",
        Reading::Differs(10830),
        INTERMEDIATE,
    ),
    (
        "composite_or_xor_replace_refine",
        Reading::Differs(6937),
        INTERMEDIATE,
    ),
    (
        "composite_page_default_pixel_and",
        Reading::Differs(6357),
        "a page whose default pixel is black, its regions combined by AND: jbig2dec 0.20 reads it otherwise without a word; poppler reads it as the crate does",
    ),
    ("generic_template0_ext", Reading::OursAlone, EXTENDED),
    (
        "generic_template0_ext_custom_at",
        Reading::OursAlone,
        EXTENDED,
    ),
    (
        "generic_template0_ext_custom_at_tpgdon",
        Reading::OursAlone,
        EXTENDED,
    ),
    (
        "generic_unknown_length_custom_at",
        Reading::Differs(6937),
        "an immediate generic region of unknown length with adaptive pixels moved: jbig2dec 0.20 stops ('more rows than stated in header'); poppler reads it as the crate does",
    ),
    (
        "halftone_combination_operators",
        Reading::Differs(460),
        "halftone patterns placed by each combination operator: jbig2dec 0.20 draws the region combined by XNOR over a default pixel of 1 otherwise, where T.88 6.6.5 step 1 fills the region with HDEFPIXEL and 6.6.5.2 combines each pattern pixel with it by HCOMBOP, so that 1 XNOR the pattern is the pattern, as the crate draws it (with HDEFPIXEL 0 jbig2dec draws the crate's page, measured): jbig2dec's reading; poppler parts on the REPLACE region alone (its list)",
    ),
    (
        "halftone_pattern_width_129",
        Reading::Differs(6937),
        OUT_OF_FIELD,
    ),
    (
        "halftone_pattern_width_255",
        Reading::Differs(6937),
        OUT_OF_FIELD,
    ),
    (
        "halftone_single_pattern",
        Reading::Differs(6937),
        "a pattern dictionary of one pattern (GRAYMAX 0, which T.88 7.4.4.1.4 allows): the halftone region's HBPP is the ceiling of log2 1, 0 (T.88 6.6.5 step 3), and Annex C, whose step 1 decodes the bitplane GSBPP - 1, defines no gray-scale image of no bitplane: free by the standard; the crate reads no bitplane, every cell's value 0 and so the one pattern, which draws the stream's picture; both references fail on it (jbig2dec: 'failed to read first byte'; poppler: 'read too many bytes')",
    ),
    ("halftone_then_refine", Reading::Differs(1291), REFERENCE),
    (
        "halftone_then_refine_default_pixel",
        Reading::Differs(12715),
        REFERENCE,
    ),
    (
        "halftone_tiles_and",
        Reading::Differs(6357),
        "halftone patterns combined by AND: jbig2dec 0.20 reads it otherwise without a word; poppler reads it as the crate does",
    ),
    (
        "halftone_tiles_xnor",
        Reading::Differs(15587),
        "halftone patterns combined by XNOR: jbig2dec 0.20 reads it otherwise without a word; poppler reads it as the crate does",
    ),
    (
        "huffman_custom_aggregate_count",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_custom_table_long_prefixes",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    ("huffman_custom_tables", Reading::Differs(5694), HUFFMAN),
    ("huffman_many_symbols", Reading::Differs(5694), HUFFMAN),
    ("huffman_text_refine", Reading::Differs(5694), HUFFMAN),
    ("huffman_text_refine_b15", Reading::Differs(5694), HUFFMAN),
    (
        "huffman_text_refine_custom",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_text_refine_custom_data_size",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_text_refine_custom_offsets",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_text_refine_custom_sizes",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_text_refine_custom_sizes_offsets",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_text_refine_custom_x_offset",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_text_refine_different_offset_tables",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_text_refine_global_tables",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "huffman_text_refine_large_offsets",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "lenient_colour_region",
        Reading::Differs(6229),
        "a region out of the standard by design (lenient.rs): jbig2dec and poppler both leave it off the page, alike; the crate draws it",
    ),
    (
        "lenient_failing_region",
        Reading::OursAlone,
        "a region out of the standard by design (lenient.rs): jbig2dec 0.20 does not end within a program's minute (its own fault: a decoder ends on any input); poppler reads it as the crate does",
    ),
    (
        "lenient_intermediate_page_refinement",
        Reading::Differs(2600),
        "a refinement of the page out of the standard's order by design (lenient.rs): jbig2dec 0.20 reads it otherwise without a word; poppler reads it as the crate does",
    ),
    (
        "lenient_necessary_extension",
        Reading::Differs(5694),
        "a necessary extension segment the decoders do not know (lenient.rs): jbig2dec 0.20 stops at it ('unhandled necessary extension'); poppler passes over it as the crate does, and parts from it on the stream's text region (its list)",
    ),
    (
        "lenient_refinement_of_immediate_region",
        Reading::Differs(1261),
        "a refinement referring to an immediate region, out of the standard by design (lenient.rs): jbig2dec and poppler both leave the refinement off, alike; the crate refines the region",
    ),
    (
        "lenient_unknown_length_intermediate",
        Reading::Neither,
        "an intermediate generic region of unknown length, which T.88 7.2.7 leaves open to an immediate generic region alone (lenient.rs): the crate refuses the file, as jbig2dec 0.20 does; poppler reads it (its list)",
    ),
    (
        "malformed_reused_contexts_of_another_template",
        Reading::TheirsAlone,
        "contexts retained under another template (malformed.rs): the crate refuses it, jbig2dec decodes past it with an error",
    ),
    (
        "malformed_symbol_dictionary_empty_export_runs",
        Reading::TheirsAlone,
        "a symbol dictionary whose export runs are empty (malformed.rs): the crate refuses it, jbig2dec draws a page all the same",
    ),
    (
        "malformed_symbol_dictionary_empty_height_classes",
        Reading::Neither,
        "a symbol dictionary of empty height classes (malformed.rs): the crate refuses it; jbig2dec 0.20 does not end within a program's minute",
    ),
    (
        "malformed_symbol_dictionary_garbage_data",
        Reading::TheirsAlone,
        "a symbol dictionary of garbage (malformed.rs): the crate refuses it, jbig2dec draws a page all the same",
    ),
    (
        "memory_halftone_grid",
        Reading::Differs(1),
        "a halftone grid larger than the page (memory tests): jbig2dec 0.20 stops ('failed to read first byte') one pixel short; poppler reads it as the crate does",
    ),
    (
        "memory_symbol_dictionary_global",
        Reading::TheirsAlone,
        "a symbol dictionary holding more symbols than it states: the crate refuses it before it holds them, jbig2dec draws a page all the same",
    ),
    (
        "memory_symbol_dictionary_large_symbol",
        Reading::TheirsAlone,
        "as memory_symbol_dictionary_global",
    ),
    ("refine_lossless", Reading::Differs(6937), INTERMEDIATE),
    (
        "refine_page_part",
        Reading::Differs(2584),
        "a refinement of part of the page: jbig2dec 0.20 reads it otherwise without a word; poppler reads it as the crate does",
    ),
    (
        "refine_refined_region",
        Reading::Differs(6937),
        INTERMEDIATE,
    ),
    ("refine_template0", Reading::Differs(6937), INTERMEDIATE),
    (
        "refine_template0_custom_at",
        Reading::Differs(6937),
        INTERMEDIATE,
    ),
    (
        "refine_template0_custom_at_tpgron",
        Reading::Differs(6937),
        TPGRON_INTERMEDIATE,
    ),
    (
        "refine_template0_tpgron",
        Reading::Differs(6937),
        TPGRON_INTERMEDIATE,
    ),
    ("refine_template1", Reading::Differs(6937), INTERMEDIATE),
    (
        "refine_template1_tpgron",
        Reading::Differs(6937),
        TPGRON_INTERMEDIATE,
    ),
    (
        "refine_trailing_7fff_stripped_many",
        Reading::Differs(10830),
        INTERMEDIATE,
    ),
    ("symbol_context_reuse", Reading::Differs(5694), RETAINED),
    (
        "symbol_context_reuse_refine",
        Reading::Differs(5694),
        RETAINED,
    ),
    ("symbol_huffman_aggregate", Reading::Differs(5694), HUFFMAN),
    (
        "symbol_huffman_aggregate_then_refine",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "symbol_huffman_context_reuse_refine",
        Reading::Differs(5694),
        RETAINED,
    ),
    (
        "symbol_huffman_context_reuse_refine_table",
        Reading::Differs(5694),
        RETAINED,
    ),
    (
        "symbol_huffman_refine_after_arithmetic",
        Reading::Differs(1127),
        RETAINED,
    ),
    (
        "symbol_huffman_refine_offsets",
        Reading::Differs(218),
        "symbols refined under Huffman coding with offsets: jbig2dec 0.20 decodes the refined symbol to noise, all 218 pixels inside its one instance, where it decodes the same refinement under arithmetic coding as the crate (`symbol_refine_offsets`): its fault lies in what Huffman coding adds, T.88 6.5.8.2.2 steps 2 to 5 (the ID by the codes of 6.5.8.2.3, RDX and RDY by Table B.15, BMSIZE by Table B.1, the bytes aligned); poppler decodes the refined symbol as the crate does (its list): jbig2dec's reading",
    ),
    (
        "symbol_huffman_refine_one",
        Reading::Differs(212),
        "a symbol refined under Huffman coding: jbig2dec 0.20 reads it otherwise without a word; poppler as the crate but for its text-region difference",
    ),
    (
        "symbol_huffman_refine_text_refine",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "symbol_huffman_refine_text_refine_export",
        Reading::Differs(5694),
        HUFFMAN,
    ),
    (
        "symbol_many_dictionaries",
        Reading::Differs(5694),
        "many symbol dictionaries: jbig2dec 0.20 leaves the page empty without a word; poppler as the crate but for its text-region difference",
    ),
    (
        "text_instance_far_left",
        Reading::Differs(3044),
        "a symbol instance placed far left of its region: jbig2dec 0.20 draws otherwise without a word; poppler as the crate but for its text-region difference",
    ),
];

/// Verifies: REQ-PDF-155, REQ-PDF-20. Technique: differential, partition.
/// Oracle: reference -- jbig2dec, Debian's pinned (decision 0077):
/// every page of every stream of the crate equal pixel for pixel, but
/// those `JBIG2DEC_READS_OTHERWISE` names, each read as it says.
#[test]
#[ignore = "an oracle: needs the pinned jbig2dec, and unshare, and the mechanism stage runs it"]
fn jbig2dec_decodes_the_crate_s_streams_to_its_pages_but_the_named() {
    let place = place();
    assert_readings("jbig2dec", JBIG2DEC_READS_OTHERWISE, false, |name, _| {
        jbig2dec(place.path(), name)
    });
}

/// A PDF file of one page of `width` by `height` points that draws one
/// image over it, at a pixel a point: the image's data `page` and its
/// `/JBIG2Globals` `globals`, both embedded streams (T.88 Annex D.3).
fn pdf(globals: &[u8], page: &[u8], (width, height): (usize, usize)) -> Vec<u8> {
    let stream = |dictionary: String, data: &[u8]| {
        let mut object = dictionary.into_bytes();
        object.extend_from_slice(b"\nstream\n");
        object.extend_from_slice(data);
        object.extend_from_slice(b"\nendstream");
        object
    };
    let drawn = format!("q {width} 0 0 {height} 0 0 cm /I Do Q\n");
    let objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] \
             /Resources << /XObject << /I 4 0 R >> >> /Contents 5 0 R >>"
        )
        .into_bytes(),
        stream(
            format!(
                "<< /Type /XObject /Subtype /Image /Width {width} /Height {height} \
                 /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /JBIG2Decode \
                 /DecodeParms << /JBIG2Globals 6 0 R >> /Length {} >>",
                page.len()
            ),
            page,
        ),
        stream(format!("<< /Length {} >>", drawn.len()), drawn.as_bytes()),
        stream(format!("<< /Length {} >>", globals.len()), globals),
    ];
    let mut file = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (index, object) in objects.iter().enumerate() {
        offsets.push(file.len());
        file.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        file.extend_from_slice(object);
        file.extend_from_slice(b"\nendobj\n");
    }
    let table = file.len();
    file.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in offsets {
        file.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    file.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    file
}

/// The first page of the stream `name` as poppler decodes it from a PDF
/// file's image at the size `ours` decoded it to: its segments of no page
/// as the image's globals and those of its first page as its data, the
/// file's end-of-page and end-of-file segments left out (ISO 32000-2
/// 7.4.7); the image's samples as `pdfimages` writes them, a PBM file,
/// undrawn. Not asked where the crate decoded no page, as poppler is
/// asked at the crate's size.
fn poppler(place: &Path, name: &str, ours: &Decoded) -> (Decoded, String) {
    let Some(first) = ours.as_ref().ok().and_then(|pages| pages.first()) else {
        return (Err("not asked".to_owned()), String::new());
    };
    let size = (first.first().map_or(0, Vec::len), first.len());
    let file = common::stream(name);
    let segments = segments(&file);
    let number = segments
        .iter()
        .map(|segment| segment.page)
        .filter(|&page| page != 0)
        .min()
        .unwrap_or(1);
    let joined = |wanted: u32| -> Vec<u8> {
        segments
            .iter()
            .filter(|segment| {
                segment.page == wanted && segment.kind != END_OF_PAGE && segment.kind != END_OF_FILE
            })
            .flat_map(|segment| segment.header.iter().chain(&segment.data).copied())
            .collect()
    };
    let path = place.join(format!("{name}.pdf"));
    std::fs::write(&path, pdf(&joined(0), &joined(number), size))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let prefix = place.join(name);
    let (_, said) = asked(
        "pdfimages",
        place,
        &[
            "-f",
            "1",
            "-l",
            "1",
            &path.to_string_lossy(),
            &prefix.to_string_lossy(),
        ],
    );
    let written = place.join(format!("{name}-000.pbm"));
    let pages =
        std::fs::read(written).map_or_else(|_| Vec::new(), |bytes| portable_bitmaps(&bytes));
    read_as(pages, said)
}

/// The streams poppler 25.03 reads otherwise than the crate -- `(stream,
/// reading, why)` -- most where jbig2dec reads them as the crate does.
const POPPLER_READS_OTHERWISE: &[(&str, Reading, &str)] = &[
    (
        "composite_refinement_region_outside_page",
        Reading::Differs(226),
        "a refinement region reaching past the page: jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "composite_regions_outside_page",
        Reading::Differs(456),
        "regions reaching past the page: jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    ("file_pages", Reading::Differs(33), TEXT_REGION),
    (
        "generic_template0_ext",
        Reading::Differs(8853),
        "the extended template of 12 adaptive pixels: poppler reads four ('464 extraneous bytes'), jbig2dec none (NYI)",
    ),
    (
        "generic_template0_ext_custom_at",
        Reading::Differs(8851),
        "as generic_template0_ext",
    ),
    (
        "generic_template0_ext_custom_at_tpgdon",
        Reading::Differs(7661),
        "as generic_template0_ext",
    ),
    (
        "halftone_10_bitplanes_mmr",
        Reading::Differs(42),
        "ten MMR-coded bit planes of a halftone region: jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "halftone_combination_operators",
        Reading::Differs(75),
        "the region combined by REPLACE: poppler's last 8 of its 40 columns (x 102 to 109) are not the pattern, where T.88 6.6.5.2 writes each pattern pixel into the region; poppler's other four regions are the crate's: poppler's reading",
    ),
    (
        "halftone_replace_word_aligned",
        Reading::Differs(1309),
        "halftone patterns placed by REPLACE at whole words: jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "halftone_rotated_grid",
        Reading::Differs(26),
        "a rotated halftone grid: jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "halftone_rotated_grid_skip",
        Reading::Differs(5111),
        "a rotated halftone grid with cells skipped (HENABLESKIP): jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "halftone_rotated_grid_skip_template1",
        Reading::Differs(5316),
        "as halftone_rotated_grid_skip",
    ),
    (
        "halftone_rotated_grid_skip_template2",
        Reading::Differs(5198),
        "as halftone_rotated_grid_skip",
    ),
    (
        "halftone_rotated_grid_skip_template3",
        Reading::Differs(4272),
        "as halftone_rotated_grid_skip",
    ),
    (
        "halftone_single_pattern",
        Reading::Differs(2432),
        "a pattern dictionary of one pattern: free by the standard, see the jbig2dec list",
    ),
    (
        "halftone_skip_unused",
        Reading::Differs(3070),
        "a halftone region skipping unused cells: poppler stops ('8 extraneous bytes after segment'); jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "huffman_custom_aggregate_count",
        Reading::Differs(15),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_custom_table_htlow_min",
        Reading::Differs(5694),
        "a custom Huffman table at its lowest HTLOW: poppler stops ('2 extraneous bytes after segment'); jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "huffman_custom_table_long_prefixes",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_custom_tables",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_many_symbols",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_standard_tables",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_symbol_id_run_codes",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "huffman_table_b12_transposed",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_tables_b10_b13",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_tables_b5_b3_b7_b9_b12",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    ("huffman_text_refine", Reading::Differs(48), TEXT_REGION_MMR),
    (
        "huffman_text_refine_b15",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_custom",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_custom_data_size",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_custom_offsets",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_custom_sizes",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_custom_sizes_offsets",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_custom_x_offset",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_different_offset_tables",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_global_tables",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_text_refine_large_offsets",
        Reading::Differs(15),
        TEXT_REGION_MMR,
    ),
    (
        "huffman_trailing_unused_symbols",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "huffman_uncompressed_symbols",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "lenient_colour_region",
        Reading::Differs(6229),
        "out of the standard by design: see the jbig2dec list",
    ),
    (
        "lenient_gray_value_out_of_range",
        Reading::Differs(3860),
        "a grey value past the patterns, out of the standard by design (lenient.rs): poppler stops ('Bad pattern bitmap'); jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "lenient_missing_final_oob",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "lenient_missing_final_oob_huffman",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    (
        "lenient_missing_reference",
        Reading::Differs(5694),
        "a text region referring to a missing segment, by design (lenient.rs): poppler stops; jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "lenient_mmr_rows_missing",
        Reading::Differs(537),
        "MMR data cut before their rows, by design (lenient.rs): poppler stops; jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "lenient_necessary_extension",
        Reading::Differs(33),
        TEXT_REGION_ELSEWHERE,
    ),
    (
        "lenient_refinement_of_immediate_region",
        Reading::Differs(1261),
        "out of the standard by design: see the jbig2dec list",
    ),
    (
        "lenient_reserved_segment_type",
        Reading::Differs(6937),
        "a segment of a reserved type, by design (lenient.rs): poppler stops ('Unknown segment type'); jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "lenient_symbol_out_of_range",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "lenient_table_past_hthigh",
        Reading::Differs(51),
        TEXT_REGION_MMR,
    ),
    ("lenient_trailing_bytes", Reading::Differs(33), TEXT_REGION),
    (
        "lenient_truncated_segment",
        Reading::Differs(766),
        "a truncated segment, by design (lenient.rs): poppler stops; jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "lenient_unknown_length_intermediate",
        Reading::TheirsAlone,
        "an intermediate generic region of unknown length, which T.88 7.2.7 leaves open to an immediate generic region alone (lenient.rs): poppler reads it; the crate refuses it, as jbig2dec 0.20 does: poppler's reading alone",
    ),
    (
        "malformed_reused_contexts_of_another_template",
        Reading::Neither,
        "refused by the crate (malformed.rs): poppler not asked",
    ),
    (
        "malformed_symbol_dictionary_empty_export_runs",
        Reading::Neither,
        "refused by the crate (malformed.rs): poppler not asked",
    ),
    (
        "malformed_symbol_dictionary_empty_height_classes",
        Reading::Neither,
        "refused by the crate (malformed.rs): poppler not asked",
    ),
    (
        "malformed_symbol_dictionary_garbage_data",
        Reading::Neither,
        "refused by the crate (malformed.rs): poppler not asked",
    ),
    (
        "memory_symbol_dictionary_global",
        Reading::Neither,
        "refused by the crate (more symbols than stated): poppler not asked",
    ),
    (
        "memory_symbol_dictionary_large_symbol",
        Reading::Neither,
        "refused by the crate (more symbols than stated): poppler not asked",
    ),
    (
        "refine_template0_custom_at_tpgron",
        Reading::Differs(5031),
        TPGRON_POPPLER,
    ),
    (
        "refine_template0_tpgron",
        Reading::Differs(5190),
        TPGRON_POPPLER,
    ),
    (
        "refine_template1_tpgron",
        Reading::Differs(5273),
        TPGRON_POPPLER,
    ),
    ("symbol", Reading::Differs(33), TEXT_REGION),
    (
        "symbol_context_reuse",
        Reading::Differs(5694),
        "a symbol dictionary using the contexts an earlier one retained: poppler stops ('Too many symbols'), jbig2dec does not decode it (NYI)",
    ),
    (
        "symbol_context_reuse_refine",
        Reading::Differs(5694),
        "as symbol_context_reuse",
    ),
    ("symbol_custom_at", Reading::Differs(33), TEXT_REGION),
    ("symbol_global", Reading::Differs(33), TEXT_REGION),
    (
        "symbol_huffman_aggregate",
        Reading::Differs(15),
        TEXT_REGION_MMR,
    ),
    (
        "symbol_huffman_aggregate_then_refine",
        Reading::Differs(15),
        TEXT_REGION_MMR,
    ),
    (
        "symbol_huffman_context_reuse_refine",
        Reading::Differs(222),
        "retained contexts under Huffman coding: poppler reads it otherwise, jbig2dec does not decode it (NYI)",
    ),
    (
        "symbol_huffman_context_reuse_refine_table",
        Reading::Differs(222),
        "as symbol_huffman_context_reuse_refine",
    ),
    (
        "symbol_huffman_refine_after_arithmetic",
        Reading::Differs(33),
        TEXT_REGION_ELSEWHERE,
    ),
    (
        "symbol_huffman_refine_offsets",
        Reading::Differs(169),
        TEXT_REGION_MMR,
    ),
    (
        "symbol_huffman_refine_one",
        Reading::Differs(48),
        TEXT_REGION_MMR,
    ),
    (
        "symbol_huffman_refine_text_refine",
        Reading::Differs(36),
        TEXT_REGION_MMR,
    ),
    (
        "symbol_huffman_refine_text_refine_export",
        Reading::Differs(36),
        TEXT_REGION_MMR,
    ),
    (
        "symbol_large_segment_numbers",
        Reading::Differs(2784),
        "segment numbers past 65,536, referred to in four bytes: poppler stops ('Invalid JBIG2 combine'); jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "symbol_many_dictionaries",
        Reading::Differs(33),
        TEXT_REGION_ELSEWHERE,
    ),
    ("symbol_many_symbols", Reading::Differs(33), TEXT_REGION),
    ("symbol_refine_offsets", Reading::Differs(33), TEXT_REGION),
    ("symbol_refine_one", Reading::Differs(33), TEXT_REGION),
    (
        "symbol_refine_one_custom_at",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "symbol_refine_one_template1",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "symbol_refine_text_refine",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "symbol_refine_text_refine_export",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    ("symbol_template2", Reading::Differs(33), TEXT_REGION),
    (
        "text_composition",
        Reading::Differs(818),
        "text regions combined with the page by each operator: jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "text_instance_far_left",
        Reading::Differs(33),
        TEXT_REGION_ELSEWHERE,
    ),
    ("text_large_integer", Reading::Differs(33), TEXT_REGION),
    ("text_many_instances", Reading::Differs(33), TEXT_REGION),
    ("text_negative_ds_offset", Reading::Differs(33), TEXT_REGION),
    ("text_refine", Reading::Differs(33), TEXT_REGION),
    ("text_refine_custom_at", Reading::Differs(33), TEXT_REGION),
    (
        "text_refine_far_reference",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "text_refine_negative_delta_width",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    (
        "text_refine_positive_offset",
        Reading::Differs(33),
        TEXT_REGION,
    ),
    ("text_refine_template1", Reading::Differs(33), TEXT_REGION),
    (
        "text_then_refine",
        Reading::Differs(5143),
        "a text region's output refined: jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
    (
        "text_then_refine_default_pixel",
        Reading::Differs(5749),
        "as text_then_refine, on a black page: jbig2dec decodes it as the crate does: poppler's reading alone",
    ),
];

/// Verifies: REQ-PDF-155, REQ-PDF-20. Technique: differential, partition.
/// Oracle: reference -- poppler's JBIG2 decoder, xpdf's, through
/// pdfimages, Debian's pinned (decision 0077): the first page of every
/// stream of the crate the crate decodes, put in a PDF file as
/// `JBIG2Decode` reads it, decoded equal pixel for pixel, but those
/// `POPPLER_READS_OTHERWISE` names, each read as it says. (The third
/// reading where the crate and jbig2dec part.)
#[test]
#[ignore = "an oracle: needs the pinned pdfimages, and unshare, and the mechanism stage runs it"]
fn poppler_decodes_the_first_page_of_the_crate_s_streams_to_its_page_but_the_named() {
    let place = place();
    assert_readings("poppler", POPPLER_READS_OTHERWISE, true, |name, ours| {
        poppler(place.path(), name, ours)
    });
}
