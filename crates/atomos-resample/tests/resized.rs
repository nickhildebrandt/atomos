// SPDX-License-Identifier: Apache-2.0

//! The resampler's work: a raster at its size handed back, a size, a form
//! or a colour it cannot take refused by name, light averaged rather than
//! its samples, each sample weighed by Lanczos's window at its distance, a
//! flat grey kept to its last bit by black, and the same pixels whatever
//! the number of bands (REQ-PAINT-8). Moved with the resampler from the
//! decode helper's tests.

use std::num::NonZeroUsize;

use atomos_raster::{
    Alpha, Channels, ChromaLocation, Chromaticities, Chromaticity, ClosedForm, CodePoints, Colour,
    Curve, Form, Layout, MatrixCoefficients, Planar, Plane, Raster, Refused, Sample, Significant,
    Subsampling, Transfer, TransferCharacteristics,
};
use atomos_resample::{Unfit, resized};
use atomos_syscall_process::random::Seeded;
use proptest::prelude::*;

/// The bands the decode helper filters a frame's rows in.
const EIGHT: NonZeroUsize = NonZeroUsize::new(8).expect("eight is no nought");

/// The forms the resampler reads: grey or RGB, with an alpha or without,
/// of eight bits a sample or sixteen whole.
fn readable() -> Vec<(Channels, Sample)> {
    [Sample::U8, Sample::U16_WHOLE]
        .into_iter()
        .flat_map(|sample| {
            [
                Channels::Grey,
                Channels::GreyAlpha,
                Channels::Rgb,
                Channels::Rgba,
            ]
            .map(|channels| (channels, sample))
        })
        .collect()
}

/// The form of `width` by `height` pixels of interleaved `channels` of
/// `sample` in sRGB, its alpha straight where the channels have one.
fn form(width: u32, height: u32, channels: Channels, sample: Sample) -> Form {
    Form {
        width,
        height,
        layout: Layout::Interleaved(channels),
        sample,
        alpha: if channels.alpha().is_some() {
            Alpha::Straight
        } else {
            Alpha::None
        },
        colour: Colour::SRGB,
    }
}

/// The raster of `form` whose rows, without padding, are `bytes`.
fn raster(form: Form, bytes: Vec<u8>) -> Raster<'static> {
    Raster::packed(form, bytes).expect("the bytes hold the form")
}

/// The bytes of a pixel of `channels` of `sample`.
fn pixel_bytes(channels: Channels, sample: Sample) -> usize {
    channels.count() * sample.bytes()
}

/// Verifies: REQ-PAINT-8. Technique: boundary value analysis. Oracle: specification (the raster's bytes are its width times its height times a pixel's).
#[test]
fn a_raster_at_its_size_is_not_resized_and_one_whose_pixels_are_short_is_refused() {
    let at_size = raster(
        form(2, 2, Channels::GreyAlpha, Sample::U16_WHOLE),
        vec![7; 16],
    );
    assert_eq!(resized(at_size.clone(), 2, 2, EIGHT), Ok(at_size.clone()));
    // Pixels short of the size make no raster to resize.
    assert!(matches!(
        Raster::packed(
            form(2, 2, Channels::GreyAlpha, Sample::U16_WHOLE),
            vec![0; 3]
        ),
        Err(Refused::Length { .. })
    ));
    // A size of no pixel, or beyond a raster's bounds, is none to resize
    // to, nor one to resize from.
    for (width, height) in [(0, 1), (1, 0), (65_536, 1), (65_535, 65_535)] {
        assert_eq!(
            resized(at_size.clone(), width, height, EIGHT),
            Err(Unfit::Size { width, height })
        );
    }
    assert!(matches!(
        Raster::packed(
            form(0, 2, Channels::GreyAlpha, Sample::U16_WHOLE),
            Vec::<u8>::new()
        ),
        Err(Refused::Size { .. })
    ));
    for (channels, sample) in readable() {
        let bytes = pixel_bytes(channels, sample);
        let raster = raster(form(4, 4, channels, sample), vec![200; 16 * bytes]);
        let resized = resized(raster, 2, 2, EIGHT).expect("resized");
        assert_eq!(
            resized.packed_bytes().len(),
            4 * bytes,
            "{channels:?} {sample:?}"
        );
    }
}

/// Verifies: REQ-PAINT-8. Technique: equivalence partitioning (forms the resampler does not read: BGR, a premultiplied alpha, sixteen bits of ten significant, floats, planes of Y'CbCr; colours not in sRGB's transfer: none of its own, linear light). Oracle: specification (the resampler reads grey or RGB with a straight alpha last or none, of eight bits or sixteen whole, in sRGB's transfer, and refuses any other by name).
#[test]
fn a_raster_of_a_form_or_colour_the_resampler_does_not_read_is_refused_by_name() {
    let ten = Sample::U16(Significant::new(10).expect("ten bits are significant"));
    let premultiplied = Form {
        alpha: Alpha::Premultiplied,
        ..form(2, 2, Channels::Rgba, Sample::U8)
    };
    let planar = Form {
        layout: Layout::Planar(Planar {
            subsampling: Subsampling::Chroma444,
            siting: ChromaLocation::Left,
            alpha: false,
        }),
        colour: Colour::CodePoints(CodePoints {
            matrix: MatrixCoefficients::Bt709,
            ..CodePoints::SRGB
        }),
        ..form(2, 2, Channels::Grey, Sample::U8)
    };
    for unread in [
        form(2, 2, Channels::Bgr, Sample::U8),
        premultiplied,
        form(2, 2, Channels::Grey, ten),
        form(2, 2, Channels::Grey, Sample::F32),
        planar,
    ] {
        let (layout, sample) = (unread.layout, unread.sample);
        let length = unread.packed_length().expect("a few bytes");
        let raster = raster(unread, vec![0; length]);
        assert_eq!(
            resized(raster, 1, 1, EIGHT),
            Err(Unfit::Layout { layout, sample })
        );
    }
    let linear = Colour::CodePoints(CodePoints {
        transfer: TransferCharacteristics::Linear,
        ..CodePoints::SRGB
    });
    for colour in [Colour::Unstated, linear] {
        let unread = Form {
            colour: colour.clone(),
            ..form(2, 2, Channels::Rgb, Sample::U8)
        };
        let raster = raster(unread, vec![0; 12]);
        assert_eq!(
            resized(raster, 1, 1, EIGHT),
            Err(Unfit::Transfer { colour })
        );
    }
}

/// The closed form of sRGB's primaries and white with `transfer`.
fn closed(transfer: Transfer) -> Colour {
    let at = |x, y| Chromaticity::new(x, y).expect("within the diagram");
    Colour::closed(ClosedForm::Curves {
        primaries: Chromaticities {
            red: at(0.64, 0.33),
            green: at(0.30, 0.60),
            blue: at(0.15, 0.06),
            white: at(0.3127, 0.3290),
        },
        transfer,
    })
    .expect("a stated transfer")
}

/// Verifies: REQ-PAINT-8. Technique: equivalence partitioning over a raster's colour (code points of sRGB's transfer; a closed form of sRGB's transfer named; one of linear light named; one of a sampled curve). Oracle: specification (the resampler reads any colour in sRGB's transfer, however it is said, and keeps it; it refuses another by name).
#[test]
fn a_closed_form_colour_in_srgbs_transfer_is_resized_and_another_refused() {
    let pixels: Vec<u8> = (0..4 * 4 * 3)
        .map(|at| if at % 2 == 0 { 0 } else { 255 })
        .collect();
    let by_code_points = resized(
        raster(form(4, 4, Channels::Rgb, Sample::U8), pixels.clone()),
        2,
        2,
        EIGHT,
    )
    .expect("resized");
    let srgb = closed(Transfer::Named(TransferCharacteristics::Srgb));
    let unread = Form {
        colour: srgb.clone(),
        ..form(4, 4, Channels::Rgb, Sample::U8)
    };
    let by_closed_form = resized(raster(unread, pixels.clone()), 2, 2, EIGHT).expect("resized");
    assert_eq!(by_closed_form.colour(), &srgb);
    assert_eq!(by_closed_form.packed_bytes(), by_code_points.packed_bytes());
    let sampled = Transfer::Sampled(vec![
        Curve::new(vec![0.0, 0.5, 1.0]).expect("a curve within nought to one"),
    ]);
    for transfer in [Transfer::Named(TransferCharacteristics::Linear), sampled] {
        let colour = closed(transfer);
        let unread = Form {
            colour: colour.clone(),
            ..form(4, 4, Channels::Rgb, Sample::U8)
        };
        assert_eq!(
            resized(raster(unread, pixels.clone()), 2, 2, EIGHT),
            Err(Unfit::Transfer { colour })
        );
    }
}

/// Verifies: REQ-PAINT-8. Technique: equivalence partitioning over a raster's stride (a row's bytes; more, its rows padded). Oracle: specification (the padding is no pixel: a padded raster is resized as the same pixels packed).
#[test]
fn a_raster_whose_rows_are_padded_is_resized_as_its_pixels_packed() {
    let pixels: Vec<u8> = (0..8 * 4)
        .map(|at| if at % 2 == 0 { 0 } else { 255 })
        .collect();
    let packed = raster(form(8, 4, Channels::Grey, Sample::U8), pixels.clone());
    // Each row of eight samples followed by three bytes of padding, but
    // for the last.
    let mut padded = Vec::new();
    for row in pixels.as_chunks::<8>().0 {
        padded.extend_from_slice(row);
        padded.extend([9, 9, 9]);
    }
    padded.truncate(padded.len() - 3);
    let padded = Raster::new(
        form(8, 4, Channels::Grey, Sample::U8),
        vec![Plane::new(padded, 11)],
    )
    .expect("the plane holds the rows");
    assert_eq!(
        resized(padded, 4, 2, EIGHT).expect("resized"),
        resized(packed, 4, 2, EIGHT).expect("resized")
    );
}

/// Verifies: REQ-PAINT-8. Technique: equivalence partitioning over the layouts. Oracle: specification (IEC 61966-2-1: half of white's light encodes at 0.7354).
#[test]
fn a_resize_averages_light_and_not_the_samples_that_encode_it() {
    // Columns of black and white, one pixel wide, halved: half of white's
    // light, which sRGB's transfer encodes at 0.7354 of its range (188 of
    // 255) -- not at half of it, 128, as an average of the samples would.
    for (channels, sample) in readable() {
        let sixteen = sample == Sample::U16_WHOLE;
        let top: u16 = if sixteen { u16::MAX } else { 255 };
        let mut pixels = Vec::new();
        for _ in 0..32 {
            for x in 0..32_u16 {
                for channel in 0..channels.count() {
                    let alpha = channels.alpha() == Some(channel);
                    let value = if alpha || x % 2 == 1 { top } else { 0 };
                    if sixteen {
                        pixels.extend(value.to_le_bytes());
                    } else {
                        pixels.push(u8::try_from(value).expect("eight bits"));
                    }
                }
            }
        }
        let raster = raster(form(32, 32, channels, sample), pixels);
        let halved = resized(raster, 16, 16, EIGHT).expect("resized");
        // The middle pixel, away from the edges' ringing.
        let row = halved.row(0, 8).expect("the middle row");
        let at = 8 * pixel_bytes(channels, sample);
        let value = if sixteen {
            f64::from(u16::from_le_bytes([row[at], row[at + 1]]))
        } else {
            f64::from(row[at])
        };
        let share = value / f64::from(top);
        assert!(
            (share - 0.7354).abs() < 0.01,
            "{channels:?} {sample:?}: {share}"
        );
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
    let raster = raster(form(27, 3, Channels::Grey, Sample::U8), pixels);
    let reduced = resized(raster, 9, 1, EIGHT).expect("resized");
    // The middle pixel, its window wholly on the picture.
    let sample = f64::from(reduced.row(0, 0).expect("the one row")[4]);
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
    for (sample, values) in [
        (Sample::U16_WHOLE, [1_u16, 2, 7, 13, 100, 333, 2_000]),
        (Sample::U8, [1, 2, 3, 5, 9, 17, 40]),
    ] {
        let sixteen = sample == Sample::U16_WHOLE;
        for value in values {
            let pixels: Vec<u8> = if sixteen {
                [value; 64 * 64]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect()
            } else {
                vec![u8::try_from(value).expect("eight bits"); 64 * 64]
            };
            let raster = raster(form(64, 64, Channels::Grey, sample), pixels);
            let reduced = resized(raster, 20, 15, EIGHT)
                .expect("resized")
                .packed_bytes();
            let samples: Vec<u16> = if sixteen {
                reduced
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&pair| u16::from_le_bytes(pair))
                    .collect()
            } else {
                reduced.iter().map(|&sample| u16::from(sample)).collect()
            };
            assert!(
                samples.iter().all(|&sample| sample.abs_diff(value) <= 1),
                "{sample:?} {value}: {:?}",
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
    let raster = raster(form(8, 8, Channels::Rgba, Sample::U8), pixels);
    let halved = resized(raster, 4, 4, EIGHT)
        .expect("resized")
        .packed_bytes();
    for pixel in halved.as_chunks::<4>().0 {
        if pixel[3] > 0 {
            assert_eq!(pixel[1], 0, "{pixel:?}");
        }
    }
}

proptest! {
    // 64 cases, fewer than the tier's: each resizes a raster in one band
    // and in several.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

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
        (channels, sample) in proptest::sample::select(readable()),
        seed in any::<u64>(),
    ) {
        let length = (width * height) as usize * pixel_bytes(channels, sample);
        let mut stream = Seeded::new(seed);
        let pixels: Vec<u8> = (0..length).map(|_| stream.draw().to_be_bytes()[0]).collect();
        let raster = raster(form(width, height, channels, sample), pixels);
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
