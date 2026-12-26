// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: no upstream counterpart (hayro-ccitt has no property
// tests).

//! Properties over any bytes under any parameters of ISO 32000-2 table
//! 11: the decode never panics, never draws past its budget, gives no
//! more rows than asked, reads no byte past the data, and gives every
//! byte back.

use atomos_budget::{Budget, Limits, Resource};
use atomos_ccitt::{Coding, PackedRows, Parameters, decode};
use proptest::prelude::*;

/// Any coding `/K` chooses.
fn coding() -> impl Strategy<Value = Coding> {
    prop_oneof![
        Just(Coding::Group4),
        Just(Coding::Group3OneDimensional),
        Just(Coding::Group3TwoDimensional),
    ]
}

/// Any parameters, `/Columns` up to 4,000 and `/Rows` up to 300 or none.
fn parameters() -> impl Strategy<Value = Parameters> {
    (
        0_u32..4_000,
        prop::option::of(0_u32..300),
        coding(),
        any::<(bool, bool, bool)>(),
        0_u32..4,
    )
        .prop_map(
            |(columns, rows, coding, (end_of_line, encoded_byte_align, end_of_block), damaged)| {
                Parameters {
                    columns,
                    rows,
                    coding,
                    end_of_line,
                    encoded_byte_align,
                    end_of_block,
                    damaged_rows_before_error: damaged,
                }
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-25, REQ-PDF-17, REQ-PDF-18. Technique: property.
    /// Oracle: invariant. (Any bytes, any parameters, a budget of 16 KiB
    /// and 2,000 units: no panic; the bytes drawn within the limit while
    /// the rows are held and none after; no more rows than asked; the
    /// bytes read within the data; the rows packed whole.)
    #[test]
    fn any_bytes_decode_within_their_budget(
        data in prop::collection::vec(any::<u8>(), 0..1_024),
        parameters in parameters(),
        black in any::<bool>(),
    ) {
        let limits = Limits { bytes: 16 * 1024, work: 2_000 };
        let budget = Budget::new(limits);
        let mut rows = PackedRows::new(parameters.columns, black, &budget);
        let result = decode(&data, &parameters, &mut rows, &budget);
        prop_assert!(budget.drawn(Resource::Bytes) <= limits.bytes);
        prop_assert!(budget.drawn(Resource::Work) <= limits.work);
        if let Some(asked) = parameters.rows {
            prop_assert!(rows.rows() <= asked);
        }
        if let Ok(decoded) = result {
            prop_assert!(decoded.consumed <= data.len());
            prop_assert_eq!(decoded.rows, rows.rows());
        }
        let given = rows.rows();
        let (packed, reservation) = rows.into_parts();
        let stride = usize::try_from(parameters.columns.div_ceil(8)).expect("a stride fits");
        prop_assert_eq!(packed.len(), usize::try_from(given).expect("rows fit") * stride);
        drop(reservation);
        prop_assert_eq!(budget.drawn(Resource::Bytes), 0);
    }
}
