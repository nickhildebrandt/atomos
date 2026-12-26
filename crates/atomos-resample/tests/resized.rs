// SPDX-License-Identifier: Apache-2.0

//! The resampler's work: a raster at its size handed back, one that is
//! short refused, light averaged rather than its samples, each sample
//! weighed by Lanczos's window at its distance, a flat grey kept to its
//! last bit by black, and the same pixels whatever the number of bands
//! (REQ-PAINT-8). Moved with the resampler from the decode helper's tests.

use std::num::NonZeroUsize;

use atomos_resample::{Layout, Raster, Unfit, resized};
use proptest::prelude::*;

/// The bands the decode helper filters a frame's rows in.
const EIGHT: NonZeroUsize = NonZeroUsize::new(8).expect("eight is no nought");

/// Verifies: REQ-PAINT-8. Technique: boundary value analysis. Oracle: specification (the raster's bytes are its width times its height times a pixel's).
#[test]
fn a_raster_at_its_size_is_not_resized_and_one_whose_pixels_are_short_is_refused() {
    let raster = Raster {
        width: 2,
        height: 2,
        layout: Layout::G16a16,
        pixels: vec![7; 16],
    };
    assert_eq!(resized(raster.clone(), 2, 2, EIGHT), Ok(raster.clone()));
    let short = Raster {
        pixels: vec![0; 3],
        ..raster.clone()
    };
    assert_eq!(resized(short, 1, 1, EIGHT), Err(Unfit::Short));
    assert_eq!(resized(raster.clone(), 0, 1, EIGHT), Err(Unfit::Empty));
    let empty = Raster {
        width: 0,
        pixels: Vec::new(),
        ..raster
    };
    assert_eq!(resized(empty, 1, 1, EIGHT), Err(Unfit::Empty));
    for layout in Layout::ALL {
        let raster = Raster {
            width: 4,
            height: 4,
            layout,
            pixels: vec![200; 16 * layout.pixel_bytes()],
        };
        let resized = resized(raster, 2, 2, EIGHT).expect("resized");
        assert_eq!(resized.pixels.len(), 4 * layout.pixel_bytes(), "{layout:?}");
    }
}

/// Verifies: REQ-PAINT-8. Technique: equivalence partitioning over the layouts. Oracle: specification (IEC 61966-2-1: half of white's light encodes at 0.7354).
#[test]
fn a_resize_averages_light_and_not_the_samples_that_encode_it() {
    // Columns of black and white, one pixel wide, halved: half of white's
    // light, which sRGB's transfer encodes at 0.7354 of its range (188 of
    // 255) -- not at half of it, 128, as an average of the samples would.
    for layout in Layout::ALL {
        let top: u16 = if layout.sixteen_bits() { u16::MAX } else { 255 };
        let mut pixels = Vec::new();
        for _ in 0..32 {
            for x in 0..32_u16 {
                for channel in 0..layout.channels() {
                    let alpha = layout.has_alpha() && channel + 1 == layout.channels();
                    let sample = if alpha || x % 2 == 1 { top } else { 0 };
                    if layout.sixteen_bits() {
                        pixels.extend(sample.to_le_bytes());
                    } else {
                        pixels.push(u8::try_from(sample).expect("eight bits"));
                    }
                }
            }
        }
        let raster = Raster {
            width: 32,
            height: 32,
            layout,
            pixels,
        };
        let halved = resized(raster, 16, 16, EIGHT).expect("resized");
        // The middle pixel, away from the edges' ringing.
        let at = (8 * 16 + 8) * layout.pixel_bytes();
        let sample = if layout.sixteen_bits() {
            f64::from(u16::from_le_bytes([
                halved.pixels[at],
                halved.pixels[at + 1],
            ]))
        } else {
            f64::from(halved.pixels[at])
        };
        let share = sample / f64::from(top);
        assert!((share - 0.7354).abs() < 0.01, "{layout:?}: {share}");
    }
}

/// Verifies: REQ-PAINT-8. Technique: worked example. Oracle: specification (Lanczos's window by its definition).
#[test]
fn a_reduction_by_three_weighs_each_sample_by_lanczos_s_window_at_its_distance() {
    // Lanczos3 stretched by three: a sample at the target pixel's centre
    // takes the window's peak, one three pixels on its first zero, one
    // nine on its edge. Every third column white, on the target's centres:
    // each target pixel sums its own column alone -- the window is nought
    // at every other white one -- so its light is the peak's share of the
    // window's whole sum. The oracle: the window by its definition.
    let window = |x: f64| {
        if x == 0.0 {
            1.0
        } else {
            let x = x * std::f64::consts::PI;
            3.0 * x.sin() * (x / 3.0).sin() / (x * x)
        }
    };
    let whole: f64 = (-8..=8).map(|offset| window(f64::from(offset) / 3.0)).sum();
    let light = 1.0 / whole;
    let encoded = if light <= 0.003_130_8 {
        12.92 * light
    } else {
        1.055 * light.powf(1.0 / 2.4) - 0.055
    };
    let pixels: Vec<u8> = (0..3)
        .flat_map(|_| (0..27).map(|column| if column % 3 == 1 { 255 } else { 0 }))
        .collect();
    let raster = Raster {
        width: 27,
        height: 3,
        layout: Layout::G8,
        pixels,
    };
    let reduced = resized(raster, 9, 1, EIGHT).expect("resized");
    // The middle pixel, its window wholly on the picture.
    let sample = f64::from(reduced.pixels[4]);
    assert!(
        (sample - encoded * 255.0).abs() <= 1.0,
        "{sample} against {}",
        encoded * 255.0
    );
}

/// Verifies: REQ-PAINT-8. Technique: boundary value analysis by black. Oracle: specification (a flat grey's light is its every pixel's).
#[test]
fn a_resize_keeps_a_flat_grey_by_black_to_its_last_bit() {
    // A flat grey has the light of its every pixel, and is put back into
    // the transfer as the value it was: by black too, where the transfer
    // is steepest and a coarse table of linear light would skip values.
    for (layout, values) in [
        (Layout::G16, [1_u16, 2, 7, 13, 100, 333, 2_000]),
        (Layout::G8, [1, 2, 3, 5, 9, 17, 40]),
    ] {
        for value in values {
            let pixels: Vec<u8> = if layout.sixteen_bits() {
                [value; 64 * 64]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect()
            } else {
                vec![u8::try_from(value).expect("eight bits"); 64 * 64]
            };
            let raster = Raster {
                width: 64,
                height: 64,
                layout,
                pixels,
            };
            let reduced = resized(raster, 20, 15, EIGHT).expect("resized");
            let samples: Vec<u16> = if layout.sixteen_bits() {
                reduced
                    .pixels
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&pair| u16::from_le_bytes(pair))
                    .collect()
            } else {
                reduced
                    .pixels
                    .iter()
                    .map(|&sample| u16::from(sample))
                    .collect()
            };
            assert!(
                samples.iter().all(|&sample| sample.abs_diff(value) <= 1),
                "{layout:?} {value}: {:?}",
                &samples[..4]
            );
        }
    }
}

/// Verifies: REQ-PAINT-8. Technique: equivalence partitioning over the
/// layouts. Oracle: specification (a transparent pixel has no colour to
/// lend: its alpha is multiplied in before the sums).
#[test]
fn a_transparent_pixel_lends_its_neighbours_no_colour() {
    // Red opaque beside green wholly transparent: every pixel of the
    // halved raster that is not transparent is pure red.
    let pixels: Vec<u8> = (0..8)
        .flat_map(|_| {
            (0..8).flat_map(|x| {
                if x < 4 {
                    [255, 0, 0, 255]
                } else {
                    [0, 255, 0, 0]
                }
            })
        })
        .collect();
    let raster = Raster {
        width: 8,
        height: 8,
        layout: Layout::R8g8b8a8,
        pixels,
    };
    let halved = resized(raster, 4, 4, EIGHT).expect("resized");
    for pixel in halved.pixels.as_chunks::<4>().0 {
        if pixel[3] > 0 {
            assert_eq!(pixel[1], 0, "{pixel:?}");
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "64 cases, fewer than the tier's: each resizes a raster in one band and in several."
    ))]

    /// Verifies: REQ-PAINT-8. Technique: metamorphic (the bands a
    /// target's rows are filtered in change nothing). Oracle: the same
    /// resize in one band.
    #[test]
    fn the_pixels_are_the_same_in_any_number_of_bands(
        width in 1_u32..40,
        height in 1_u32..40,
        target_width in 1_u32..40,
        target_height in 1_u32..40,
        threads in 1_usize..12,
        layout in proptest::sample::select(Layout::ALL.to_vec()),
        seed in any::<u64>(),
    ) {
        let length = (width * height) as usize * layout.pixel_bytes();
        let mut state = seed;
        let pixels: Vec<u8> = (0..length)
            .map(|_| {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                state.to_be_bytes()[0]
            })
            .collect();
        let raster = Raster { width, height, layout, pixels };
        let one = resized(raster.clone(), target_width, target_height, NonZeroUsize::MIN);
        let many = resized(
            raster,
            target_width,
            target_height,
            NonZeroUsize::new(threads).expect("at least one"),
        );
        prop_assert_eq!(one, many);
    }
}
