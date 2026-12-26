// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/wavelet.rs` at upstream commit abc33a272
// by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the reduction chosen exactly, the metamorphic
// relation with the forward transform, the bytes of a reduced decode and
// the trace lines are atomos's own.

//! Decoding at a reduced resolution (T.800 B.5 and F.3): upstream's
//! reduced pictures as references, the choice of the reduction as the
//! settings document it, and the relation the standard gives between a
//! reduced decode and the full one. A decode `k` levels below the top is
//! the LL band of the `k`-th decomposition level; for a reversible
//! (5-3) codestream coded without loss, the full decode is the image the
//! encoder transformed, so the integer forward transform of T.800
//! F.4.8.2 applied `k` times to the full decode, tile by tile, is that
//! LL band exactly: tolerance 0. The irreversible 9-7 wavelet has no
//! such exact relation and is left to its references.

mod common;

use atomos_budget::{Budget, Exhausted, Limits, Resource, Stop};
use atomos_jpeg2000::{Error, Image, Settings};

use common::{Picture, check_with, decode, reference, stream, unlimited};

/// Settings asking for `width` by `height`.
fn target(width: u32, height: u32) -> Settings {
    Settings {
        target_size: Some((width, height)),
        ..Settings::default()
    }
}

/// Verifies: REQ-PDF-23. Technique: partition. Oracle: reference.
/// (Half the size: one level discarded.)
#[test]
fn half_the_size_decodes_to_upstreams_first_reduction() {
    check_with(
        "codestream_gray",
        &target(64, 48),
        &reference("wavelet_reduced_resolution_1"),
    );
}

/// Verifies: REQ-PDF-23. Technique: partition. Oracle: reference.
#[test]
fn a_quarter_of_the_size_decodes_to_upstreams_second_reduction() {
    check_with(
        "codestream_gray",
        &target(32, 24),
        &reference("wavelet_reduced_resolution_2"),
    );
}

/// Verifies: REQ-PDF-23. Technique: partition. Oracle: reference.
#[test]
fn an_eighth_of_the_size_decodes_to_upstreams_third_reduction() {
    check_with(
        "codestream_gray",
        &target(16, 12),
        &reference("wavelet_reduced_resolution_3"),
    );
}

/// Verifies: REQ-PDF-23. Technique: partition. Oracle: reference.
#[test]
fn a_sixteenth_of_the_size_decodes_to_upstreams_fourth_reduction() {
    check_with(
        "codestream_gray",
        &target(8, 6),
        &reference("wavelet_reduced_resolution_4"),
    );
}

/// Verifies: REQ-PDF-23. Technique: boundary. Oracle: reference.
/// (Every level discarded: the LL band of the last.)
#[test]
fn the_smallest_size_decodes_to_upstreams_lowest_resolution() {
    check_with(
        "codestream_gray",
        &target(4, 3),
        &reference("wavelet_reduced_lowest"),
    );
}

/// Verifies: REQ-PDF-23. Technique: combinatorial. Oracle: reference.
#[test]
fn a_subsampled_image_at_an_offset_decodes_reduced_to_its_reference() {
    check_with(
        "codestream_subsampling_with_offset",
        &target(12, 16),
        &reference("wavelet_reduced_subsampled"),
    );
}

/// Verifies: REQ-PDF-23. Technique: combinatorial. Oracle: reference.
#[test]
fn an_image_at_a_large_offset_decodes_reduced_to_its_reference() {
    check_with(
        "codestream_offset_large",
        &target(32, 24),
        &reference("wavelet_reduced_offset"),
    );
}

/// Verifies: REQ-PDF-23. Technique: boundary. Oracle: reference.
#[test]
fn precincts_limiting_code_blocks_decode_reduced_to_their_reference() {
    check_with(
        "wavelet_reduced_precinct_limited",
        &target(4, 6),
        &reference("wavelet_reduced_precinct_limited"),
    );
}

/// Verifies: REQ-PDF-23. Technique: boundary. Oracle: reference.
/// (Asked for more than the image has: the full resolution.)
#[test]
fn a_size_larger_than_the_image_decodes_at_the_full_resolution() {
    check_with("codestream_gray", &target(1000, 1000), &reference("main_r"));
}

/// Verifies: REQ-PDF-23. Technique: decision-table. Oracle: reference.
/// (A palette's indices are not reduced: the full resolution.)
#[test]
fn an_image_with_a_palette_decodes_at_the_full_resolution() {
    check_with("palette_small", &target(1, 1), &reference("palette_small"));
}

/// Verifies: REQ-PDF-23. Technique: combinatorial. Oracle: reference.
#[test]
fn components_of_differing_levels_decode_reduced_to_their_reference() {
    check_with(
        "codestream_levels_per_component",
        &target(64, 48),
        &reference("wavelet_reduced_per_component_levels"),
    );
}

/// The size `stream` decodes to when `settings` ask.
fn decoded_size(name: &str, settings: &Settings) -> (u32, u32) {
    let data = stream(name);
    let budget = unlimited();
    let image = Image::read(&data, settings, &budget).expect("the stream reads");
    image.decoded_size()
}

/// Verifies: REQ-PDF-23. Technique: boundary. Oracle: specification.
/// (128 by 96 with five levels: each size from one past a reduction's to
/// exactly it chooses that reduction; one more in either dimension the
/// one above; the full resolution where even it is smaller.)
#[test]
fn the_reduction_chosen_is_the_smallest_whose_size_is_at_least_the_one_asked() {
    let cases = [
        ((128, 96), (128, 96)),
        ((65, 48), (128, 96)),
        ((64, 49), (128, 96)),
        ((64, 48), (64, 48)),
        ((33, 1), (64, 48)),
        ((1, 25), (64, 48)),
        ((32, 24), (32, 24)),
        ((16, 12), (16, 12)),
        ((8, 6), (8, 6)),
        ((4, 3), (4, 3)),
        ((1, 1), (4, 3)),
        ((0, 0), (4, 3)),
        ((129, 1), (128, 96)),
    ];
    for (asked, expected) in cases {
        assert_eq!(
            decoded_size("codestream_gray", &target(asked.0, asked.1)),
            expected,
            "asked for {asked:?}"
        );
    }
    assert_eq!(
        decoded_size("codestream_gray", &Settings::default()),
        (128, 96)
    );
    // 61 by 47: a reduction rounds the edges up (T.800 B-15).
    assert_eq!(
        decoded_size("codestream_odd_size", &target(16, 12)),
        (16, 12)
    );
    assert_eq!(
        decoded_size("codestream_odd_size", &target(16, 13)),
        (31, 24)
    );
}

/// The image and tile grid of a one-component codestream's SIZ marker
/// (T.800 A.5.1), and the levels of its COD (A.6.1).
#[derive(Debug, Clone, Copy)]
struct Grid {
    image: (u64, u64, u64, u64),
    tile_size: (u64, u64),
    tile_offset: (u64, u64),
    subsampling: (u64, u64),
    levels: u32,
}

/// The grid of the stream `name`, which must be of one unsigned 8-bit
/// component coded reversibly.
fn grid(name: &str) -> Grid {
    let data = stream(name);
    let number = |offset: usize| {
        u64::from(u32::from_be_bytes(
            data[offset..offset + 4].try_into().expect("four bytes"),
        ))
    };
    assert_eq!(&data[..4], b"\xFF\x4F\xFF\x51", "{name}: a raw codestream");
    assert_eq!(
        &data[40..45],
        &[0, 1, 7, data[43], data[44]],
        "{name}: one unsigned 8-bit component"
    );
    let mut offset = 4 + usize::from(u16::from_be_bytes([data[4], data[5]]));
    loop {
        let marker = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let length = usize::from(u16::from_be_bytes([data[offset + 2], data[offset + 3]]));
        if marker == 0xFF52 {
            // Scod, SGcod's four bytes, then the levels and, last of
            // SPcod's five, the transformation: 1 for the 5-3.
            assert_eq!(data[offset + 13], 1, "{name}: reversible");
            return Grid {
                image: (number(16), number(20), number(8), number(12)),
                tile_size: (number(24), number(28)),
                tile_offset: (number(32), number(36)),
                subsampling: (u64::from(data[43]), u64::from(data[44])),
                levels: u32::from(data[offset + 9]),
            };
        }
        offset += 2 + length;
    }
}

/// The edge `value` of the full grid at a reduction by `divisor`.
fn reduced(value: u64, divisor: u64) -> u64 {
    value.div_ceil(divisor)
}

/// `value` reflected into `start..end` (T.800 F.3.7's periodic symmetric
/// extension).
fn reflect(mut value: i64, start: i64, end: i64) -> i64 {
    while value < start || value >= end {
        value = if value < start {
            2 * start - value
        } else {
            2 * (end - 1) - value
        };
    }
    value
}

/// One level of the forward reversible transform (T.800 F.4.8.2) of a
/// signal whose first sample is at the coordinate `start`, in place:
/// high-pass samples at odd coordinates, low-pass at even.
fn forward_1d(signal: &mut [i64], start: i64) {
    let end = start + i64::try_from(signal.len()).expect("a length fits");
    if signal.len() == 1 {
        if start % 2 != 0 {
            signal[0] *= 2;
        }
        return;
    }
    let input = signal.to_vec();
    let at = |values: &[i64], coordinate: i64| {
        values[usize::try_from(reflect(coordinate, start, end) - start).expect("inside")]
    };
    let odd = |coordinate: i64| {
        at(&input, coordinate)
            - (at(&input, coordinate - 1) + at(&input, coordinate + 1)).div_euclid(2)
    };
    for (index, value) in signal.iter_mut().enumerate() {
        let coordinate = start + i64::try_from(index).expect("an index fits");
        *value = if coordinate % 2 != 0 {
            odd(coordinate)
        } else {
            at(&input, coordinate) + (odd(coordinate - 1) + odd(coordinate + 1) + 2).div_euclid(4)
        };
    }
}

/// The LL band `levels` levels down of the samples of the region
/// `(x0, y0, x1, y1)`, row by row: the forward transform, vertical then
/// horizontal (F.4.8.1), and the samples at even coordinates kept.
fn low_band(mut samples: Vec<i64>, mut region: (u64, u64, u64, u64), levels: u32) -> Vec<i64> {
    let signed = |value: u64| i64::try_from(value).expect("a coordinate fits");
    for _ in 0..levels {
        let (x0, y0, x1, y1) = region;
        let (width, height) = (
            usize::try_from(x1 - x0).expect("fits"),
            usize::try_from(y1 - y0).expect("fits"),
        );
        if width == 0 || height == 0 {
            return Vec::new();
        }
        for column in 0..width {
            let mut values: Vec<i64> = (0..height)
                .map(|row| samples[row * width + column])
                .collect();
            forward_1d(&mut values, signed(y0));
            for (row, value) in values.into_iter().enumerate() {
                samples[row * width + column] = value;
            }
        }
        for row in samples.chunks_exact_mut(width) {
            forward_1d(row, signed(x0));
        }
        let mut low = Vec::new();
        for (row, values) in samples.chunks_exact(width).enumerate() {
            if (y0 + u64::try_from(row).expect("fits")) % 2 == 0 {
                low.extend(
                    values
                        .iter()
                        .enumerate()
                        .filter(|(column, _)| (x0 + u64::try_from(*column).expect("fits")) % 2 == 0)
                        .map(|(_, value)| *value),
                );
            }
        }
        samples = low;
        region = (
            reduced(x0, 2),
            reduced(y0, 2),
            reduced(x1, 2),
            reduced(y1, 2),
        );
    }
    samples
}

/// The full decode `full` of the stream with `grid` brought `levels`
/// levels down by the forward transform, tile by tile, as 8-bit samples.
fn forward(full: &Picture, grid: &Grid, levels: u32) -> Picture {
    let divisor = 1 << levels;
    let (dx, dy) = grid.subsampling;
    let (x0, y0, x1, y1) = grid.image;
    // The component's region (T.800 B-12), full and reduced.
    let component = (
        x0.div_ceil(dx),
        y0.div_ceil(dy),
        x1.div_ceil(dx),
        y1.div_ceil(dy),
    );
    let small = (
        reduced(component.0, divisor),
        reduced(component.1, divisor),
        reduced(component.2, divisor),
        reduced(component.3, divisor),
    );
    let full_width = component.2 - component.0;
    let small_width = small.2 - small.0;
    let mut samples = vec![0; usize::try_from(small_width * (small.3 - small.1)).expect("fits")];
    let (tile_width, tile_height) = grid.tile_size;
    let (tile_x, tile_y) = grid.tile_offset;
    let columns = (x1 - tile_x).div_ceil(tile_width);
    let rows = (y1 - tile_y).div_ceil(tile_height);
    for (p, q) in (0..rows).flat_map(|q| (0..columns).map(move |p| (p, q))) {
        // The tile (B-7) and its tile-component (B-12).
        let tile = (
            (tile_x + p * tile_width).max(x0),
            (tile_y + q * tile_height).max(y0),
            (tile_x + (p + 1) * tile_width).min(x1),
            (tile_y + (q + 1) * tile_height).min(y1),
        );
        let region = (
            tile.0.div_ceil(dx),
            tile.1.div_ceil(dy),
            tile.2.div_ceil(dx),
            tile.3.div_ceil(dy),
        );
        let mut values = Vec::new();
        for y in region.1..region.3 {
            for x in region.0..region.2 {
                let index = usize::try_from((y - component.1) * full_width + (x - component.0))
                    .expect("fits");
                values.push(i64::from(full.samples[index]) - 128);
            }
        }
        let low = low_band(values, region, levels);
        let low_region = (
            reduced(region.0, divisor),
            reduced(region.1, divisor),
            reduced(region.2, divisor),
            reduced(region.3, divisor),
        );
        let low_width = low_region.2 - low_region.0;
        for (index, value) in low.into_iter().enumerate() {
            let index = u64::try_from(index).expect("fits");
            let (x, y) = (
                low_region.0 + index % low_width,
                low_region.1 + index / low_width,
            );
            let place = usize::try_from((y - small.1) * small_width + (x - small.0)).expect("fits");
            samples[place] = u8::try_from((value + 128).clamp(0, 255)).expect("clamped");
        }
    }
    Picture {
        width: u32::try_from(small_width).expect("fits"),
        height: u32::try_from(small.3 - small.1).expect("fits"),
        channels: 1,
        samples,
    }
}

/// Verifies: REQ-PDF-23. Technique: metamorphic. Oracle: relation.
/// (For each reversible lossless fixture and each reduction its levels
/// allow: the reduced decode equals the forward transform of the full
/// decode, exactly. Fixtures of even, odd and one-row sizes, at offsets
/// odd and large, of one tile and of many, subsampled.)
#[test]
fn a_reduced_decode_is_the_low_band_of_the_full_decode() {
    for name in [
        "codestream_gray",
        "codestream_odd_size",
        "codestream_offset",
        "codestream_offset_large",
        "codestream_tiles_offset_many",
        "codestream_single_row_odd_offset",
        "codestream_levels_8",
        "codestream_subsampling_with_offset",
    ] {
        let grid = grid(name);
        let full = decode(name, &Settings::default()).expect("the full decode");
        for levels in 1..=grid.levels {
            let expected = forward(&full, &grid, levels);
            let settings = target(expected.width, expected.height);
            let actual = decode(name, &settings).expect("the reduced decode");
            assert_eq!(
                (actual.width, actual.height),
                (expected.width, expected.height),
                "{name} at {levels} levels down"
            );
            assert_eq!(actual, expected, "{name} at {levels} levels down");
        }
    }
}

/// The least bytes a budget must have for the stream `name` to be read
/// and decoded with `settings`, found by bisection.
fn least_bytes(name: &str, settings: &Settings) -> u64 {
    let data = stream(name);
    let decodes = |bytes: u64| {
        let budget = Budget::new(Limits {
            bytes,
            work: u64::MAX,
        });
        Image::read(&data, settings, &budget)
            .and_then(|image| image.decode(&budget))
            .is_ok()
    };
    let (mut low, mut high) = (0, 1 << 30);
    assert!(decodes(high), "{name} decodes in a GiB");
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if decodes(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

/// Verifies: REQ-PDF-23, REQ-PDF-17. Technique: boundary. Oracle: specification.
/// (A page drawn small decodes small: a decode a quarter the size, a
/// sixteenth of the samples, holds under an eighth of the full decode's
/// bytes -- the rest is the code-block buffers, whose size the
/// code-blocks set -- and at least its own plane and output; the full
/// decode is refused with them.)
#[test]
fn a_reduced_decode_holds_the_bytes_of_the_reduced_image() {
    let small = target(32, 24);
    let reduced = least_bytes("codestream_gray", &small);
    let full = least_bytes("codestream_gray", &Settings::default());
    assert!(
        reduced >= 32 * 24 * (4 + 1),
        "{reduced}: a plane and the output"
    );
    assert!(full >= 128 * 96 * (4 + 1), "{full}: a plane and the output");
    assert!(reduced * 8 < full, "{reduced} against {full}");
    let data = stream("codestream_gray");
    let budget = Budget::new(Limits {
        bytes: reduced,
        work: u64::MAX,
    });
    let image = Image::read(&data, &Settings::default(), &budget).expect("the header reads");
    assert!(matches!(
        image.decode(&budget),
        Err(Error::Stopped(Stop::Exhausted(Exhausted {
            resource: Resource::Bytes,
            ..
        })))
    ));
}
