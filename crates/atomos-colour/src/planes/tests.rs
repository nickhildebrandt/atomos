// SPDX-License-Identifier: Apache-2.0

//! The upsampling of a frame's chroma, private to the conversion of its
//! planes, held to the places H.273's table 8 gives its samples: a chroma
//! plane that rises evenly, the edges, and any plane against a reference
//! computed from the places themselves.

use atomos_raster::{ChromaLocation, Subsampling};
use proptest::collection::vec;
use proptest::prelude::{any, prop_assert, proptest};
use proptest::sample::select;

use super::{Plane, Upsampled, taps};

/// A frame's size and where its chroma lies.
#[derive(Debug, Clone, Copy)]
struct Sited {
    width: usize,
    height: usize,
    subsampling: Subsampling,
    location: ChromaLocation,
}

/// A side or an index as a double.
fn real(at: usize) -> f64 {
    f64::from(u32::try_from(at).expect("a small side"))
}

/// The chroma of a frame `sited`, its chroma plane holding `chroma` packed
/// at its width as sixteen-bit samples, little-endian, upsampled row by
/// row.
fn upsampled(sited: Sited, chroma: &[u16]) -> Vec<f32> {
    let size = sited.subsampling.chroma_size(sited.width, sited.height);
    let bytes: Vec<u8> = chroma
        .iter()
        .flat_map(|sample| sample.to_le_bytes())
        .collect();
    let plane = Plane {
        bytes: &bytes,
        stride: 2 * size[0],
        wide: true,
    };
    let [across, down] = taps(
        sited.subsampling,
        sited.location.offset_halves(),
        [sited.width, sited.height],
        size,
    );
    let mut rows = Upsampled::new(plane, size[0], &across, &down);
    (0..sited.height)
        .flat_map(|y| rows.row(y).to_vec())
        .collect()
}

/// Where the luma sample `at` lies among the chroma samples along a side
/// subsampled by `factor`, the first chroma sample `offset` luma samples
/// past the first luma sample: H.273's table 8 read as a place.
fn place(at: usize, factor: usize, offset: f64) -> f64 {
    (real(at) - offset) / real(factor)
}

/// The offset of a location along a side subsampled by `factor`, in luma
/// samples: table 8's for a chroma sample spanning two luma samples --
/// nought on the first, a half between them, one on the second -- scaled
/// to the span from the first of `factor` luma samples to the last.
fn offset(location: ChromaLocation, factor: usize, down: bool) -> f64 {
    let (across, below) = match location {
        ChromaLocation::Left => (0.0, 0.5),
        ChromaLocation::Centre => (0.5, 0.5),
        ChromaLocation::TopLeft => (0.0, 0.0),
        ChromaLocation::Top => (0.5, 0.0),
        ChromaLocation::BottomLeft => (0.0, 1.0),
        ChromaLocation::Bottom => (0.5, 1.0),
    };
    let span = real(factor - 1);
    if down { below * span } else { across * span }
}

/// The reference: the chroma at the luma sample `column`, `row` of a frame
/// `sited` by the definition -- the place of the sample among the chroma
/// samples each way, the two nearest mixed by its distance from each, a
/// place past an edge taking the edge's sample.
fn reference(sited: Sited, chroma: &[u16], column: usize, row: usize) -> f64 {
    let [factor_across, factor_down] = sited.subsampling.factors();
    let [width, height] = sited.subsampling.chroma_size(sited.width, sited.height);
    let sample = |across: f64, down: f64| {
        // The last sample at or before the place, the first where the
        // place is before it.
        let index =
            |place: f64, size: usize| (0..size).rev().find(|&at| real(at) <= place).unwrap_or(0);
        f64::from(chroma[index(down, height) * width + index(across, width)])
    };
    let across = place(
        column,
        factor_across,
        offset(sited.location, factor_across, false),
    );
    let down = place(row, factor_down, offset(sited.location, factor_down, true));
    let (left, top) = (across.floor(), down.floor());
    let (rightward, downward) = (across - left, down - top);
    let upper = sample(left, top) * (1.0 - rightward) + sample(left + 1.0, top) * rightward;
    let lower =
        sample(left, top + 1.0) * (1.0 - rightward) + sample(left + 1.0, top + 1.0) * rightward;
    upper * (1.0 - downward) + lower * downward
}

/// Verifies: REQ-COLOUR-5. Technique: partition. Oracle: specification
/// (H.273 table 8): chroma that rises by 4 a column and 16 a row is
/// upsampled, wherever a luma sample's place lies within the chroma
/// samples, to the rise at that place -- 4 times its distance across from
/// the first chroma sample's centre, in chroma samples, and 16 times its
/// distance down -- for every location of 4:2:0, the place across alone
/// for 4:2:2 and 4:1:1, a span of four luma samples sited in halves of it,
/// the place down alone for 4:4:0, and each sample itself for 4:4:4.
#[test]
fn chroma_rising_evenly_is_upsampled_to_the_rise_at_each_place() {
    let (width, height) = (24, 10);
    for subsampling in Subsampling::ALL {
        let [chroma_width, chroma_height] = subsampling.chroma_size(width, height);
        let chroma: Vec<u16> = (0..chroma_height)
            .flat_map(|row| (0..chroma_width).map(move |column| 100 + 4 * column + 16 * row))
            .map(|value| u16::try_from(value).expect("small"))
            .collect();
        let [factor_across, factor_down] = subsampling.factors();
        let (last_across, last_down) = (real(chroma_width - 1), real(chroma_height - 1));
        for location in ChromaLocation::ALL {
            let sited = Sited {
                width,
                height,
                subsampling,
                location,
            };
            let rows = upsampled(sited, &chroma);
            let mut held = 0;
            for y in 0..height {
                for x in 0..width {
                    let u = place(x, factor_across, offset(location, factor_across, false));
                    let v = place(y, factor_down, offset(location, factor_down, true));
                    if !(0.0..=last_across).contains(&u) || !(0.0..=last_down).contains(&v) {
                        continue;
                    }
                    let expected = 100.0 + 4.0 * u + 16.0 * v;
                    let got = f64::from(rows[y * width + x]);
                    assert!(
                        (got - expected).abs() < 1e-4,
                        "{subsampling:?} {location:?} at {x}, {y}: {got} for {expected}"
                    );
                    held += 1;
                }
            }
            assert!(held >= 100, "{subsampling:?} {location:?}: {held} places");
        }
    }
}

/// Verifies: REQ-COLOUR-5. Technique: boundary. Oracle: specification:
/// a 4:2:0 picture of one luma sample has one chroma sample, which every
/// location gives it; the first column and row of a centred location
/// take the edge's sample, past which nothing lies.
#[test]
fn the_edges_take_the_edge_s_chroma() {
    let sited = |width, height, subsampling, location| Sited {
        width,
        height,
        subsampling,
        location,
    };
    for location in ChromaLocation::ALL {
        let one = sited(1, 1, Subsampling::Chroma420, location);
        assert_eq!(upsampled(one, &[77]), [77.0]);
    }
    let chroma = [10, 30];
    let across = sited(4, 1, Subsampling::Chroma422, ChromaLocation::Centre);
    assert_eq!(upsampled(across, &chroma), [10.0, 15.0, 25.0, 30.0]);
    let left = sited(4, 1, Subsampling::Chroma422, ChromaLocation::Left);
    assert_eq!(upsampled(left, &chroma), [10.0, 20.0, 30.0, 30.0]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COLOUR-5. Technique: property. Oracle: reference (the
    /// bilinear mix at each luma sample's place by table 8, computed in
    /// doubles from the places): any chroma plane of any size, any
    /// subsampling and any location is upsampled to the reference within
    /// a thousandth of a code value.
    #[test]
    fn any_chroma_is_upsampled_as_its_definition_says(
        width in 1_usize..27,
        height in 1_usize..15,
        subsampling in select(Subsampling::ALL.to_vec()),
        location in select(ChromaLocation::ALL.to_vec()),
        values in vec(any::<u16>(), 27 * 15),
    ) {
        let [chroma_width, chroma_height] = subsampling.chroma_size(width, height);
        let chroma = &values[..chroma_width * chroma_height];
        let sited = Sited { width, height, subsampling, location };
        let rows = upsampled(sited, chroma);
        for y in 0..height {
            for x in 0..width {
                let expected = reference(sited, chroma, x, y);
                let got = f64::from(rows[y * width + x]);
                prop_assert!((got - expected).abs() < 1e-3, "at {}, {}: {} for {}", x, y, got, expected);
            }
        }
    }
}
