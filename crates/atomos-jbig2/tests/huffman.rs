// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/huffman.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the grouping by partition is atomos's own.

//! Huffman coded symbol dictionaries and text regions (T.88 Annex B):
//! the standard tables, the custom tables of a tables segment, the run
//! codes of symbol IDs, and refinement with its own tables.

mod common;

use common::check_all;

/// Verifies: REQ-PDF-20. Technique: partition. Oracle: reference.
/// (Each standard table a dictionary or a region selects: B.1 to B.15,
/// B.12 in a transposed region, and symbols stored uncompressed.)
#[test]
fn every_standard_table_decodes_to_its_reference() {
    check_all(&[
        ("huffman_standard_tables", "honeycomb"),
        ("huffman_tables_b10_b13", "honeycomb"),
        ("huffman_tables_b5_b3_b7_b9_b12", "honeycomb"),
        ("huffman_table_b12_transposed", "honeycomb"),
        ("huffman_uncompressed_symbols", "honeycomb"),
        ("huffman_many_symbols", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: syntax. Oracle: reference.
/// (Tables segments, section 7.4.13: custom tables, HTLOW at its least,
/// long prefixes, an aggregation count by a custom table.)
#[test]
fn every_custom_table_decodes_to_its_reference() {
    check_all(&[
        ("huffman_custom_tables", "honeycomb"),
        ("huffman_custom_table_htlow_min", "honeycomb"),
        ("huffman_custom_table_long_prefixes", "honeycomb"),
        ("huffman_custom_aggregate_count", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: syntax. Oracle: reference.
/// (Symbol ID codes by their run codes, section 7.4.3.1.7, and a
/// dictionary whose last symbols no region uses.)
#[test]
fn symbol_id_run_codes_decode_to_their_reference() {
    check_all(&[
        ("huffman_symbol_id_run_codes", "honeycomb"),
        ("huffman_trailing_unused_symbols", "honeycomb"),
    ]);
}

/// Verifies: REQ-PDF-20. Technique: combinatorial. Oracle: reference.
/// (Refinement in a Huffman text region: standard and custom tables for
/// the sizes, the offsets and the data size, B.15, large offsets, tables
/// in the globals.)
#[test]
fn every_refinement_in_a_huffman_text_region_decodes_to_its_reference() {
    check_all(&[
        ("huffman_text_refine", "honeycomb"),
        ("huffman_text_refine_b15", "honeycomb"),
        ("huffman_text_refine_large_offsets", "honeycomb"),
        ("huffman_text_refine_different_offset_tables", "honeycomb"),
        ("huffman_text_refine_custom_x_offset", "honeycomb"),
        ("huffman_text_refine_custom", "honeycomb"),
        ("huffman_text_refine_custom_offsets", "honeycomb"),
        ("huffman_text_refine_custom_sizes", "honeycomb"),
        ("huffman_text_refine_custom_sizes_offsets", "honeycomb"),
        ("huffman_text_refine_custom_data_size", "honeycomb"),
        ("huffman_text_refine_global_tables", "honeycomb"),
    ]);
}
