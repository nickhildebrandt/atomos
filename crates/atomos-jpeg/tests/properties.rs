// SPDX-License-Identifier: Apache-2.0

//! Any bytes, and fixtures with bytes changed, read and decoded without a
//! panic, within the budget, every byte given back; and the samples a
//! decode gives always its size times its components.

mod common;

use atomos_budget::{Budget, Limits, Resource};
use atomos_jpeg::{Damage, Jpeg, Output, Size};
use proptest::prelude::*;

use common::fixture;

/// The bytes a run may hold.
const BYTES: u64 = 16 << 20;

/// The fixtures the changed bytes start from: a baseline, a progressive,
/// a grey, an RGB and a CMYK JPEG; one of a scan a component, one
/// subsampled 4:2:0, one of two bands, one of inks of every black and one
/// with restart markers.
const FIXTURES: [&str; 10] = [
    "rgb.jpg",
    "progressive.jpg",
    "grey.jpg",
    "rgb-stored.jpg",
    "cmyk.jpg",
    "rgb-scans.jpg",
    "rgb-420-progressive.jpg",
    "two-bands.jpg",
    "cmyk-inks.jpg",
    "rgb-restart.jpg",
];

/// The outputs a decode may be asked for.
const OUTPUTS: [Output; 3] = [
    Output::Screen,
    Output::Components { transformed: false },
    Output::Components { transformed: true },
];

/// `data` read with `damage` and decoded in `output` at `size` on a
/// budget of 16 MiB and 2^20 units of work; asserts that it held its
/// output's bytes beside more while it ran, that the samples are the size
/// it says times its components, held by their reservation, and that every
/// byte was given back.
fn decode_within_budget(data: &[u8], damage: Damage, output: Output, size: Size) {
    let budget = Budget::new(Limits {
        bytes: BYTES,
        work: 1 << 20,
    });
    if let Ok(jpeg) = Jpeg::read(data, damage, &budget) {
        let expected = jpeg.size_at(size);
        if let Ok(decoded) = jpeg.decode(output, size, &budget) {
            assert!(budget.most_held() > decoded.reservation.bytes());
            assert_eq!(Some((decoded.width, decoded.height)), expected);
            assert!(matches!(decoded.components, 1..=4));
            assert_eq!(
                decoded.samples.len(),
                usize::try_from(u64::from(decoded.width) * u64::from(decoded.height))
                    .expect("fits")
                    * usize::from(decoded.components)
            );
            assert_eq!(
                decoded.reservation.bytes(),
                u64::try_from(decoded.samples.len()).expect("fits")
            );
        }
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// A size a decode may be asked for.
fn sizes() -> impl Strategy<Value = Size> {
    prop_oneof![
        Just(Size::Whole),
        (0..80_u32, 0..80_u32).prop_map(|(width, height)| Size::AtLeast { width, height }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-25, REQ-FORMAT-258. Technique: property. Oracle:
    /// invariant. (Bytes after a JPEG's start of image, read with each
    /// damage and decoded in each output.)
    #[test]
    fn any_bytes_decode_without_a_panic_within_the_budget(
        rest in prop::collection::vec(any::<u8>(), 0..512),
        concealed in any::<bool>(),
        output in 0..OUTPUTS.len(),
        size in sizes(),
    ) {
        let mut data = vec![0xFF, 0xD8];
        data.extend_from_slice(&rest);
        let damage = if concealed { Damage::Concealed } else { Damage::Refused };
        decode_within_budget(&data, damage, OUTPUTS[output], size);
    }

    /// Verifies: REQ-PDF-25, REQ-FORMAT-258. Technique: property. Oracle:
    /// invariant. (Up to eight bytes of a fixture changed, or the fixture
    /// cut, read with each damage and decoded in each output at any size.)
    #[test]
    fn changed_fixtures_decode_without_a_panic_within_the_budget(
        fixture_index in 0..FIXTURES.len(),
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
        cut in prop::option::weighted(0.25, any::<prop::sample::Index>()),
        concealed in any::<bool>(),
        output in 0..OUTPUTS.len(),
        size in sizes(),
    ) {
        let mut data = fixture(FIXTURES[fixture_index]);
        for (place, value) in changes {
            let index = place.index(data.len());
            data[index] = value;
        }
        if let Some(cut) = cut {
            data.truncate(cut.index(data.len()));
        }
        let damage = if concealed { Damage::Concealed } else { Damage::Refused };
        decode_within_budget(&data, damage, OUTPUTS[output], size);
    }
}
