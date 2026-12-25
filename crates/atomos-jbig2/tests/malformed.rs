// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `tests/malformed.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the budget each stream is held to is atomos's own.

//! Streams no encoder writes: each is read and decoded within its budget,
//! refused or not, and nothing panics (REQ-PDF-25).

mod common;

use atomos_budget::Resource;

use common::{decode_file, limited, stream};

/// Verifies: REQ-PDF-25. Technique: fault-injection. Oracle: invariant.
/// (Retained contexts of another template, an MMR region of no row, a
/// Huffman value past its range, a text placement past `i32`, a
/// dictionary with empty export runs, one with empty height classes and
/// one of garbage: each decodes or is refused, within a budget of 16 MiB
/// and 2^24 units of work, all its bytes given back.)
#[test]
fn malformed_streams_end_within_their_budget() {
    for name in [
        "malformed_reused_contexts_of_another_template",
        "malformed_mmr_region_with_height_0",
        "malformed_huffman_value_out_of_range",
        "malformed_text_placement_out_of_range",
        "malformed_symbol_dictionary_empty_export_runs",
        "malformed_symbol_dictionary_empty_height_classes",
        "malformed_symbol_dictionary_garbage_data",
    ] {
        let data = stream(name);
        let budget = limited(1 << 24, 1 << 24);
        let pages = decode_file(&data, &budget);
        drop(pages);
        assert_eq!(
            budget.drawn(Resource::Bytes),
            0,
            "{name}: every byte given back"
        );
        assert!(
            budget.drawn(Resource::Work) <= 1 << 24,
            "{name}: the work within its limit"
        );
    }
}
