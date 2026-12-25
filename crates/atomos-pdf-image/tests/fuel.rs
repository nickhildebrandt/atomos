// SPDX-License-Identifier: Apache-2.0

//! The fuel of a decode (`atomos_pdf_image::fuel`): what the work a decode
//! may spend is reckoned from.

use atomos_pdf_image::{
    FUEL_FLOOR, FUEL_PER_CODED_BYTE, FUEL_PER_KIB_OF_SAMPLES, FUEL_PER_ROW, Work, fuel,
};

/// Verifies: REQ-PDF-18. Technique: boundary. Oracle: specification.
/// The floor alone for nothing; a unit's worth of each term at its
/// boundary -- 1,024 samples and one more, a row, a coded byte; and no
/// overflow at the largest counts, the fuel then the largest there is.
#[test]
fn the_fuel_is_the_floor_and_each_term_s_units() {
    assert_eq!(fuel(Work::default()), FUEL_FLOOR);
    let samples = |samples| Work {
        samples,
        ..Work::default()
    };
    assert_eq!(fuel(samples(1)), FUEL_FLOOR + FUEL_PER_KIB_OF_SAMPLES);
    assert_eq!(fuel(samples(1024)), FUEL_FLOOR + FUEL_PER_KIB_OF_SAMPLES);
    assert_eq!(
        fuel(samples(1025)),
        FUEL_FLOOR + 2 * FUEL_PER_KIB_OF_SAMPLES
    );
    assert_eq!(
        fuel(Work {
            rows: 3,
            coded_bytes: 5,
            ..Work::default()
        }),
        FUEL_FLOOR + 3 * FUEL_PER_ROW + 5 * FUEL_PER_CODED_BYTE
    );
    assert_eq!(
        fuel(Work {
            samples: u64::MAX,
            rows: u64::MAX,
            coded_bytes: u64::MAX,
        }),
        u64::MAX
    );
}
