// SPDX-License-Identifier: Apache-2.0

//! The upsampling of a frame's chroma, private to the conversion of its
//! planes, held to the places H.273's table 8 gives its samples: a chroma
//! plane that rises evenly, the edges, and any plane against a reference
//! computed from the places themselves.

use proptest::collection::vec;
use proptest::prelude::{any, prop_assert, proptest};
use proptest::sample::select;

use super::{Plane, Planes, Upsampled, taps};
use crate::code_points::{ChromaLocation, Subsampling};

/// Planes of `width` by `height` whose chroma planes are both `chroma`,
/// packed at their widths.
fn planes<'a>(
    width: usize,
    height: usize,
    subsampling: Subsampling,
    location: ChromaLocation,
    luma: &'a [u16],
    chroma: &'a [u16],
) -> Planes<'a, u16> {
    let [chroma_width, _] = subsampling.chroma_size(width, height);
    Planes {
        width,
        height,
        subsampling,
        location,
        luma: Plane {
            samples: luma,
            stride: width,
        },
        cb: Plane {
            samples: chroma,
            stride: chroma_width,
        },
        cr: Plane {
            samples: chroma,
            stride: chroma_width,
        },
    }
}

/// Every row of the chroma of `planes` upsampled, row by row.
fn upsampled(planes: &Planes<'_, u16>) -> Vec<f32> {
    let chroma = planes.subsampling.chroma_size(planes.width, planes.height);
    let [across, down] = taps(planes, chroma);
    let mut rows = Upsampled::new(planes.cb, chroma[0], &across, &down);
    (0..planes.height)
        .flat_map(|y| rows.row(y).to_vec())
        .collect()
}

/// Where the luma sample `at` lies among the chroma samples along a side
/// subsampled by `factor`, the first chroma sample `offset` luma samples
/// past the first luma sample: H.273's table 8 read as a place.
fn place(at: usize, factor: usize, offset: f64) -> f64 {
    let at = f64::from(u32::try_from(at).expect("a small side"));
    let factor = f64::from(u32::try_from(factor).expect("1 or 2"));
    (at - offset) / factor
}

/// The offset of a location along a side subsampled by `factor`, in luma
/// samples: table 8's, where the side is subsampled.
fn offset(location: ChromaLocation, factor: usize, down: bool) -> f64 {
    let (across, below) = match location {
        ChromaLocation::Left => (0.0, 0.5),
        ChromaLocation::Centre => (0.5, 0.5),
        ChromaLocation::TopLeft => (0.0, 0.0),
        ChromaLocation::Top => (0.5, 0.0),
        ChromaLocation::BottomLeft => (0.0, 1.0),
        ChromaLocation::Bottom => (0.5, 1.0),
    };
    if factor == 1 {
        0.0
    } else if down {
        below
    } else {
        across
    }
}

/// The reference: the chroma at the luma sample `column`, `row` by the
/// definition -- the place of the sample among the chroma samples each
/// way, the two nearest mixed by its distance from each, a place past an
/// edge taking the edge's sample.
fn reference(planes: &Planes<'_, u16>, chroma: &[u16], column: usize, row: usize) -> f64 {
    let [factor_across, factor_down] = planes.subsampling.factors();
    let [width, height] = planes.subsampling.chroma_size(planes.width, planes.height);
    let sample = |across: f64, down: f64| {
        // The last sample at or before the place, the first where the
        // place is before it.
        let index = |place: f64, size: usize| {
            (0..size)
                .rev()
                .find(|&at| f64::from(u32::try_from(at).expect("a small side")) <= place)
                .unwrap_or(0)
        };
        f64::from(chroma[index(down, height) * width + index(across, width)])
    };
    let across = place(
        column,
        factor_across,
        offset(planes.location, factor_across, false),
    );
    let down = place(row, factor_down, offset(planes.location, factor_down, true));
    let (left, top) = (across.floor(), down.floor());
    let (rightward, downward) = (across - left, down - top);
    let upper = sample(left, top) * (1.0 - rightward) + sample(left + 1.0, top) * rightward;
    let lower =
        sample(left, top + 1.0) * (1.0 - rightward) + sample(left + 1.0, top + 1.0) * rightward;
    upper * (1.0 - downward) + lower * downward
}

/// Verifies: REQ-COLOUR-5. Technique: partition. Oracle: specification
/// (H.273 table 8): chroma that rises by 4 a column and 16 a row is
/// upsampled, away from the edges, to the rise at each luma sample's
/// place -- 4 times its distance across from the first chroma sample's
/// centre, in chroma samples, and 16 times its distance down -- for
/// every location of 4:2:0, the place across alone for 4:2:2, and each
/// sample itself for 4:4:4.
#[test]
fn chroma_rising_evenly_is_upsampled_to_the_rise_at_each_place() {
    let (width, height) = (12, 10);
    let luma = vec![0; width * height];
    for subsampling in [
        Subsampling::Chroma420,
        Subsampling::Chroma422,
        Subsampling::Chroma444,
    ] {
        let [chroma_width, chroma_height] = subsampling.chroma_size(width, height);
        let chroma: Vec<u16> = (0..chroma_height)
            .flat_map(|row| (0..chroma_width).map(move |column| 100 + 4 * column + 16 * row))
            .map(|value| u16::try_from(value).expect("small"))
            .collect();
        let [factor_across, factor_down] = subsampling.factors();
        for location in ChromaLocation::ALL {
            let planes = planes(width, height, subsampling, location, &luma, &chroma);
            let rows = upsampled(&planes);
            for y in 2..height - 2 {
                for x in 2..width - 2 {
                    let u = place(x, factor_across, offset(location, factor_across, false));
                    let v = place(y, factor_down, offset(location, factor_down, true));
                    let expected = 100.0 + 4.0 * u + 16.0 * v;
                    let got = f64::from(rows[y * width + x]);
                    assert!(
                        (got - expected).abs() < 1e-4,
                        "{subsampling:?} {location:?} at {x}, {y}: {got} for {expected}"
                    );
                }
            }
        }
    }
}

/// Verifies: REQ-COLOUR-5. Technique: boundary. Oracle: specification:
/// a 4:2:0 picture of one luma sample has one chroma sample, which every
/// location gives it; the first column and row of a centred location
/// take the edge's sample, past which nothing lies.
#[test]
fn the_edges_take_the_edge_s_chroma() {
    for location in ChromaLocation::ALL {
        let one = planes(1, 1, Subsampling::Chroma420, location, &[0], &[77]);
        assert_eq!(upsampled(&one), [77.0]);
    }
    let luma = [0; 4];
    let chroma = [10, 30];
    let across = planes(
        4,
        1,
        Subsampling::Chroma422,
        ChromaLocation::Centre,
        &luma,
        &chroma,
    );
    assert_eq!(upsampled(&across), [10.0, 15.0, 25.0, 30.0]);
    let left = planes(
        4,
        1,
        Subsampling::Chroma422,
        ChromaLocation::Left,
        &luma,
        &chroma,
    );
    assert_eq!(upsampled(&left), [10.0, 20.0, 30.0, 30.0]);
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
        width in 1_usize..19,
        height in 1_usize..15,
        subsampling in select(vec![Subsampling::Chroma420, Subsampling::Chroma422, Subsampling::Chroma444]),
        location in select(ChromaLocation::ALL.to_vec()),
        values in vec(any::<u16>(), 19 * 15),
    ) {
        let [chroma_width, chroma_height] = subsampling.chroma_size(width, height);
        let chroma = &values[..chroma_width * chroma_height];
        let luma = vec![0; width * height];
        let planes = planes(width, height, subsampling, location, &luma, chroma);
        let rows = upsampled(&planes);
        for y in 0..height {
            for x in 0..width {
                let expected = reference(&planes, chroma, x, y);
                let got = f64::from(rows[y * width + x]);
                prop_assert!((got - expected).abs() < 1e-3, "at {}, {}: {} for {}", x, y, got, expected);
            }
        }
    }
}
