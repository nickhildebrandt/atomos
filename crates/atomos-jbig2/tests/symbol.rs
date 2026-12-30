// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/symbol.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the grouping by partition and the streams written by
// hand are atomos's own.

//! Symbol dictionaries (T.88 section 6.5): generic and refined symbols,
//! aggregation, exported symbols, dictionaries that build on others and
//! their retained contexts.

mod common;

use atomos_jbig2::Error;

use common::{
    IMMEDIATE_TEXT_REGION, ONE_SYMBOL_IDS, SYMBOL_DICTIONARY, check_all, decode_embedded, embedded,
    huffman_text_region_data, one_pixel_dictionary, segment,
};

/// A Huffman symbol dictionary (segment `number`, referring to
/// `referred`) of refinement and aggregation by template 1: `exported`
/// and `new` symbols, its coded `data`.
fn aggregating_dictionary(
    number: u32,
    referred: &[u8],
    (exported, new): (u32, u32),
    data: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![0x10, 0x03];
    bytes.extend_from_slice(&exported.to_be_bytes());
    bytes.extend_from_slice(&new.to_be_bytes());
    bytes.extend_from_slice(data);
    segment(number, SYMBOL_DICTIONARY, referred, 1, &bytes)
}

/// Verifies: REQ-PDF-20. Technique: scenario. Oracle: specification.
/// (Section 6.5.8.2: a dictionary's first new symbol aggregates the black
/// pixel of the dictionary it refers to, its second aggregates that new
/// symbol -- a symbol of the same dictionary, numbered after the input
/// symbols -- and only the second is exported; a text region places it.)
#[test]
fn an_aggregate_of_a_symbol_of_its_own_dictionary_decodes() {
    // HCDH 1; DW 1, REFAGGNINST 2, two instances of symbol 0 (ID '00');
    // DW 0, REFAGGNINST 2, two instances of symbol 1 (ID '01'); OOB;
    // EXRUNLENGTH 2 and 1 (section 6.5.8.2.3 and 6.5.10).
    let data = [0x42, 0x00, 0x00, 0x04, 0x20, 0x00, 0x82, 0x7F, 0x10, 0x40];
    let page = embedded(
        8,
        8,
        0,
        &[
            one_pixel_dictionary(1),
            aggregating_dictionary(2, &[1], (1, 2), &data),
            segment(
                3,
                IMMEDIATE_TEXT_REGION,
                &[2],
                1,
                &huffman_text_region_data(1, &ONE_SYMBOL_IDS, &[0, 0]),
            ),
        ],
    );
    let bitmap = decode_embedded(&page).expect("the page decodes");
    let mut expected = [0; 8];
    expected[0] = 0x80;
    assert_eq!(bitmap.bytes(), expected);
}

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: specification.
/// (A refinement and aggregation count of 0, which section 6.5.8.2 does
/// not define, and an aggregation whose instances the data cut off: the
/// dictionary is refused.)
#[test]
fn a_broken_aggregation_refuses_its_dictionary() {
    for (data, error) in [(0x40, Error::SymbolDictionary), (0x42, Error::Truncated)] {
        let page = embedded(8, 8, 0, &[aggregating_dictionary(1, &[], (1, 1), &[data])]);
        assert_eq!(decode_embedded(&page).map(drop), Err(error), "{data:#04x}");
    }
}

/// Verifies: REQ-PDF-20. Technique: fault-injection. Oracle: specification.
/// (Section 6.5.10's export flags: a run past the dictionary's one symbol,
/// and one symbol exported where the header states two, are refused.)
#[test]
fn export_runs_that_break_the_header_are_refused() {
    // The one black pixel of `one_pixel_dictionary`, its runs replaced.
    let dictionary = |exported: u32, runs: [u8; 2]| {
        let mut data = vec![0x00, 0x01];
        data.extend_from_slice(&exported.to_be_bytes());
        data.extend_from_slice(&1_u32.to_be_bytes());
        data.extend_from_slice(&[0x5F, 0x80, 0x80]);
        data.extend_from_slice(&runs);
        segment(1, SYMBOL_DICTIONARY, &[], 1, &data)
    };
    // EXRUNLENGTH 0 then 2 by B.1: '0 0000', '0 0010'; 0 then 1.
    for (broken, error) in [
        (dictionary(1, [0x00, 0x80]), Error::SymbolOutOfRange),
        (dictionary(2, [0x00, 0x40]), Error::ExportedCount),
    ] {
        let page = embedded(8, 8, 0, &[broken]);
        assert_eq!(decode_embedded(&page).map(drop), Err(error));
    }
}

/// Verifies: REQ-PDF-25. Technique: boundary. Oracle: invariant.
/// (A dictionary holds 2^20 symbols at most, new or exported: one stating
/// 2^20 + 1 exported is refused before it is decoded; and one whose height
/// class goes on past the new symbols its header states, section
/// 6.5.5, is refused.)
#[test]
fn a_dictionary_past_its_symbol_counts_is_refused() {
    let dictionary = |exported: u32, data: &[u8]| {
        let mut bytes = vec![0x00, 0x01];
        bytes.extend_from_slice(&exported.to_be_bytes());
        bytes.extend_from_slice(&1_u32.to_be_bytes());
        bytes.extend_from_slice(data);
        segment(1, SYMBOL_DICTIONARY, &[], 1, &bytes)
    };
    // HCDH 1, DW 1, then DW 0 for a second symbol of the one stated.
    for (broken, error) in [
        (dictionary((1 << 20) + 1, &[]), Error::TooManySymbols),
        (dictionary(1, &[0x40, 0x00]), Error::MoreSymbolsThanStated),
    ] {
        let page = embedded(8, 8, 0, &[broken]);
        assert_eq!(decode_embedded(&page).map(drop), Err(error));
    }
}

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (A dictionary of generic symbols: with no symbol, in template 2, with
/// custom adaptive pixels, many dictionaries, large segment numbers, in
/// the globals, many symbols.)
#[test]
fn every_dictionary_of_generic_symbols_decodes_to_its_reference() {
    check_all(&[
        ("symbol", "honeycomb"),
        ("symbol_empty", "honeycomb"),
        ("symbol_template2", "honeycomb"),
        ("symbol_custom_at", "honeycomb"),
        ("symbol_many_dictionaries", "honeycomb"),
        ("symbol_large_segment_numbers", "honeycomb"),
        ("symbol_global", "honeycomb"),
        ("symbol_many_symbols", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: combinatorial. Oracle: reference.
/// (Symbols refined from one other and aggregated from several, section
/// 6.5.8.2: arithmetic and Huffman, template 0 and 1, custom adaptive
/// pixels and offsets.)
#[test]
fn every_refined_and_aggregated_symbol_decodes_to_its_reference() {
    check_all(&[
        ("symbol_refine_one", "honeycomb"),
        ("symbol_refine_offsets", "honeycomb"),
        ("symbol_refine_one_custom_at", "honeycomb"),
        ("symbol_refine_one_template1", "honeycomb"),
        ("symbol_aggregate", "honeycomb"),
        ("symbol_aggregate_then_refine", "honeycomb"),
        ("symbol_huffman_refine_one", "honeycomb"),
        ("symbol_huffman_refine_offsets", "honeycomb"),
        ("symbol_huffman_aggregate", "honeycomb"),
        ("symbol_huffman_aggregate_then_refine", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: scenario. Oracle: reference.
/// (A dictionary's symbols refined by a text region, and exported from a
/// dictionary that refines them, arithmetic and Huffman.)
#[test]
fn symbols_refined_in_a_text_region_decode_to_their_reference() {
    check_all(&[
        ("symbol_refine_text_refine", "honeycomb"),
        ("symbol_huffman_refine_text_refine", "honeycomb"),
        ("symbol_refine_text_refine_export", "honeycomb"),
        ("symbol_huffman_refine_text_refine_export", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: state-transition. Oracle: reference.
/// (Bitmap contexts retained by one dictionary and used by the next,
/// section 7.4.2.2: generic and refinement contexts, and Huffman
/// refinement after arithmetic decoding.)
#[test]
fn retained_contexts_carry_from_one_dictionary_to_the_next() {
    check_all(&[
        ("symbol_context_reuse", "honeycomb"),
        ("symbol_context_reuse_refine", "honeycomb"),
        ("symbol_huffman_refine_after_arithmetic", "honeycomb"),
        ("symbol_huffman_context_reuse_refine", "honeycomb"),
        ("symbol_huffman_context_reuse_refine_table", "honeycomb"),
    ]);
}
