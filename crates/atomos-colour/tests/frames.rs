// SPDX-License-Identifier: Apache-2.0

//! A frame's planes made RGB on the processor, held through the crate's
//! interface: bars of 8- and 10-bit frames at 4:2:0 and 4:2:2 come out as
//! their colours, the transform between the frame's profile and the
//! caller's is applied in linear light, and planes that cannot be
//! converted are refused by what is wrong with them.

use atomos_colour::{
    ChromaLocation, FEWEST_SAMPLE_BITS, Layout, MOST_SAMPLE_BITS, MatrixCoefficients, Plane,
    Planes, Profile, SampleRange, Subsampling, Transform, Unconverted, Unusable, YcbcrConversion,
    rgb_of_planes,
};
use proptest::collection::vec;
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
use proptest::sample::select;

/// The transform from `source` into `target`, RGB to RGB in sixteen bits.
fn transform(source: &Profile, target: &Profile) -> Transform<u16> {
    source
        .transform_16bit(Layout::Rgb, target, Layout::Rgb)
        .expect("RGB into RGB")
}

/// BT.709's primaries with sRGB's transfer: sRGB itself, as H.273's code
/// points name it.
fn srgb_coded() -> Profile {
    Profile::coded(1, 13, true).expect("BT.709 with sRGB's transfer")
}

/// A frame of `bars`, each `bar` pixels wide and `height` high, its chroma
/// subsampled by `subsampling`: each bar's Y, Cb and Cr, the chroma taken
/// from the bar at each chroma sample's first luma column.
fn frame<S>(
    bars: &[[u16; 3]],
    bar: usize,
    height: usize,
    subsampling: Subsampling,
    sample: impl Fn(u16) -> S,
) -> (usize, Vec<S>, Vec<S>, Vec<S>) {
    let width = bars.len() * bar;
    let [across, _] = subsampling.factors();
    let [chroma_width, chroma_height] = subsampling.chroma_size(width, height);
    let luma = (0..height)
        .flat_map(|_| (0..width).map(|x| sample(bars[x / bar][0])))
        .collect();
    let chroma = |at: usize| -> Vec<S> {
        (0..chroma_height)
            .flat_map(|_| (0..chroma_width).map(|x| sample(bars[x * across / bar][at])))
            .collect()
    };
    (width, luma, chroma(1), chroma(2))
}

/// The planes of a frame `width` wide whose planes are packed at their
/// widths.
fn planes<S>(
    width: usize,
    height: usize,
    subsampling: Subsampling,
    location: ChromaLocation,
    [luma, cb, cr]: [&[S]; 3],
) -> Planes<'_, S> {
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
            samples: cb,
            stride: chroma_width,
        },
        cr: Plane {
            samples: cr,
            stride: chroma_width,
        },
    }
}

/// BT.709's 75 % bars at eight bits, limited (FFmpeg's `rainbowhd`), and
/// their colours.
const BT709_BARS: [([u16; 3], [f64; 3]); 4] = [
    ([180, 128, 128], [0.75, 0.75, 0.75]),
    ([168, 44, 136], [0.75, 0.75, 0.0]),
    ([63, 193, 204], [0.75, 0.0, 0.75]),
    ([28, 212, 120], [0.0, 0.0, 0.75]),
];

/// Verifies: REQ-COLOUR-5. Technique: partition. Oracle: specification
/// (FFmpeg's `rainbowhd` bars, BT.709 at eight bits, limited): a 4:2:0
/// frame of bars four pixels wide comes out, inside each bar, as the
/// bar's colour within an eight-bit step, for every chroma location; a
/// frame in BT.709's primaries with sRGB's transfer into sRGB changes no
/// colour.
#[test]
fn a_frame_of_bars_comes_out_as_their_colours() {
    let codes: Vec<[u16; 3]> = BT709_BARS.iter().map(|(codes, _)| *codes).collect();
    let height = 6;
    let (width, luma, cb, cr) = frame(&codes, 4, height, Subsampling::Chroma420, |code| {
        u8::try_from(code).expect("eight bits")
    });
    let conversion =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 8).expect("BT.709");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    for location in ChromaLocation::ALL {
        let planes = planes(
            width,
            height,
            Subsampling::Chroma420,
            location,
            [&luma, &cb, &cr],
        );
        let rgb = rgb_of_planes(&planes, &conversion, &into_srgb).expect("converted");
        assert_eq!(rgb.len(), width * height * 3);
        for (at, (_, colour)) in BT709_BARS.iter().enumerate() {
            for (x, y) in [(4 * at + 1, 2), (4 * at + 2, 3)] {
                let pixel = &rgb[(y * width + x) * 3..][..3];
                let expected = colour.map(|level| level * 65_535.0);
                assert!(
                    pixel
                        .iter()
                        .zip(expected)
                        .all(|(&got, want)| (f64::from(got) - want).abs() <= 257.0),
                    "{location:?} bar {at} at {x}, {y}: {pixel:?} for {expected:?}"
                );
            }
        }
    }
}

/// IEC 61966-2-1's transfer, from its encoded value to linear light.
fn srgb_to_linear(encoded: f64) -> f64 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// IEC 61966-2-1's transfer, from linear light to its encoded value.
fn linear_to_srgb(linear: f64) -> f64 {
    if linear <= 0.003_130_8 {
        linear * 12.92
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

/// ITU-R BT.2087-0's matrix from BT.2020's linear R, G and B to BT.709's
/// (section 2, its four places).
const BT2020_TO_BT709: [[f64; 3]; 3] = [
    [1.6605, -0.5876, -0.0728],
    [-0.1246, 1.1329, -0.0083],
    [-0.0182, -0.1006, 1.1187],
];

/// The colour R'G'B' in BT.2020's primaries with sRGB's transfer, in
/// sRGB: taken into linear light, converted by BT.2087's matrix, clipped
/// into sRGB's cube and encoded again.
fn bt2020_in_srgb(colour: [f64; 3]) -> [f64; 3] {
    let linear = colour.map(srgb_to_linear);
    BT2020_TO_BT709.map(|row| {
        let mixed: f64 = row
            .iter()
            .zip(linear)
            .map(|(weight, light)| weight * light)
            .sum();
        linear_to_srgb(mixed.clamp(0.0, 1.0))
    })
}

/// Two eight-bit steps in sixteen bits: the ten-bit bars' own rounding,
/// BT.2087's four places and the engine's tables together.
const TWO_STEPS: f64 = 2.0 * 257.0;

/// Verifies: REQ-COLOUR-5. Technique: partition. Oracle: specification
/// (IEC 61966-2-1's transfer and ITU-R BT.2087-0's matrix, computed here):
/// a 10-bit 4:2:2 frame of BT.2020's 75 % bars, in BT.2020's primaries
/// with sRGB's transfer, comes out in sRGB as each bar's colour taken
/// into linear light, converted and encoded again, within two eight-bit
/// steps -- and not as the same matrix applied to the encoded values,
/// which is further off than that.
#[test]
fn a_frame_is_transformed_from_its_primaries_in_linear_light() {
    let bars = [
        ([721_u16, 512, 512], [0.75, 0.75, 0.75]),
        ([682, 176, 539], [0.75, 0.75, 0.0]),
        ([509, 270, 203], [0.0, 0.75, 0.0]),
        ([237, 418, 848], [0.75, 0.0, 0.0]),
        ([64, 512, 512], [0.0, 0.0, 0.0]),
    ];
    let codes: Vec<[u16; 3]> = bars.iter().map(|(codes, _)| *codes).collect();
    let height = 2;
    let (width, luma, cb, cr) = frame(&codes, 2, height, Subsampling::Chroma422, |code| code);
    let conversion = YcbcrConversion::new(
        MatrixCoefficients::Bt2020NonConstant,
        SampleRange::Limited,
        10,
    )
    .expect("BT.2020");
    let bt2020 = Profile::coded(9, 13, true).expect("BT.2020 with sRGB's transfer");
    let into_srgb = transform(&bt2020, &Profile::srgb());
    let planes = planes(
        width,
        height,
        Subsampling::Chroma422,
        ChromaLocation::Left,
        [&luma, &cb, &cr],
    );
    let rgb = rgb_of_planes(&planes, &conversion, &into_srgb).expect("converted");
    for (at, (_, colour)) in bars.iter().enumerate() {
        let pixel = &rgb[(2 * at) * 3..][..3];
        let expected = bt2020_in_srgb(*colour).map(|sample| sample * 65_535.0);
        assert!(
            pixel
                .iter()
                .zip(expected)
                .all(|(&got, want)| (f64::from(got) - want).abs() <= TWO_STEPS),
            "bar {at}: {pixel:?} for {expected:?}"
        );
    }
    // Yellow's red, converted on the encoded values, misses the frame's by
    // more than the bound.
    let encoded_red: f64 = BT2020_TO_BT709[0]
        .iter()
        .zip([0.75, 0.75, 0.0])
        .map(|(weight, value)| weight * value)
        .sum();
    let red = f64::from(rgb[2 * 3]);
    assert!(
        (encoded_red * 65_535.0 - red).abs() > TWO_STEPS,
        "{red} against {encoded_red}"
    );
}

/// Verifies: REQ-COLOUR-5. Technique: partition. Oracle: specification
/// (H.273 equations 48-50; H.265 clause E.3.1): the identity's planes are
/// green, blue and red at 4:4:4, and refused subsampled.
#[test]
fn the_identity_s_planes_are_green_blue_and_red_whole() {
    let identity = YcbcrConversion::new(MatrixCoefficients::Identity, SampleRange::Full, 8)
        .expect("the identity");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let whole = planes(
        1,
        1,
        Subsampling::Chroma444,
        ChromaLocation::Left,
        [&[255_u8], &[0], &[0]],
    );
    let green = rgb_of_planes(&whole, &identity, &into_srgb).expect("4:4:4");
    assert!(
        green[0] <= 64 && green[1] >= 65_535 - 64 && green[2] <= 64,
        "{green:?}"
    );
    let luma = [0_u8; 4];
    let chroma = [0_u8; 1];
    for subsampling in [Subsampling::Chroma420, Subsampling::Chroma422] {
        let halved = planes(
            2,
            2,
            subsampling,
            ChromaLocation::Left,
            [&luma, &chroma, &chroma],
        );
        let refusal = rgb_of_planes(&halved, &identity, &into_srgb).expect_err("subsampled");
        assert!(
            matches!(refusal, Unconverted::SubsampledIdentity { subsampling: refused } if refused == subsampling),
            "{refusal:?}"
        );
    }
    assert_eq!(
        Unconverted::SubsampledIdentity {
            subsampling: Subsampling::Chroma420
        }
        .to_string(),
        "matrix coefficients 0, the identity, code G, B and R in planes of their own, never \
         subsampled as 4:2:0"
    );
}

/// Verifies: REQ-COLOUR-5. Technique: metamorphic. Oracle: relation (a
/// frame is the same frame whatever its rows are padded with): an odd
/// 4:2:0 frame packed at its widths and the same frame with every row of
/// every plane padded by samples of their own come out the same.
#[test]
fn padded_rows_change_nothing() {
    let (width, height) = (5, 3);
    let [chroma_width, chroma_height] = Subsampling::Chroma420.chroma_size(width, height);
    let packed = |columns: usize, rows: usize, seed: usize| -> Vec<u8> {
        (0..rows * columns)
            .map(|at| u8::try_from((at * 37 + seed) % 256).expect("a byte"))
            .collect()
    };
    let padded = |samples: &[u8], columns: usize, padding: usize| -> Vec<u8> {
        samples
            .chunks(columns)
            .flat_map(|row| {
                row.iter()
                    .copied()
                    .chain(std::iter::repeat_n(0xA5, padding))
            })
            .collect()
    };
    let luma = packed(width, height, 3);
    let cb = packed(chroma_width, chroma_height, 101);
    let cr = packed(chroma_width, chroma_height, 211);
    let conversion =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 8).expect("BT.709");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let whole = planes(
        width,
        height,
        Subsampling::Chroma420,
        ChromaLocation::Centre,
        [&luma, &cb, &cr],
    );
    let expected = rgb_of_planes(&whole, &conversion, &into_srgb).expect("packed");
    let rows = [
        padded(&luma, width, 3),
        padded(&cb, chroma_width, 2),
        padded(&cr, chroma_width, 5),
    ];
    let strided = Planes {
        luma: Plane {
            samples: &rows[0],
            stride: width + 3,
        },
        cb: Plane {
            samples: &rows[1],
            stride: chroma_width + 2,
        },
        cr: Plane {
            samples: &rows[2],
            stride: chroma_width + 5,
        },
        ..whole
    };
    assert_eq!(
        rgb_of_planes(&strided, &conversion, &into_srgb).expect("padded"),
        expected
    );
}

/// Verifies: REQ-COLOUR-5. Technique: partition. Oracle: specification:
/// samples narrower than the depth and a transform that does not take
/// and give RGB are refused by what is wrong; the engine's refusal is said
/// with its reason beneath it.
#[test]
fn a_conversion_that_cannot_be_made_is_refused_by_its_fault() {
    let ten =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 10).expect("10 bits");
    let eight =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 8).expect("8 bits");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let luma = [16_u8; 16];
    let chroma = [128_u8; 4];
    let whole = planes(
        4,
        4,
        Subsampling::Chroma420,
        ChromaLocation::Left,
        [&luma, &chroma, &chroma],
    );
    let narrow = rgb_of_planes(&whole, &ten, &into_srgb).expect_err("eight bits held");
    assert!(matches!(narrow, Unconverted::Samples { held: 8, bits: 10 }));
    assert_eq!(
        narrow.to_string(),
        "samples of 8 bits cannot hold a depth of 10"
    );
    let rgba = Profile::srgb()
        .transform_16bit(Layout::Rgb, &Profile::srgb(), Layout::Rgba)
        .expect("RGB into RGBA");
    let layouts = rgb_of_planes(&whole, &eight, &rgba).expect_err("RGBA given");
    assert!(matches!(
        layouts,
        Unconverted::Layouts {
            from: Layout::Rgb,
            to: Layout::Rgba
        }
    ));
    assert_eq!(
        layouts.to_string(),
        "the transform of the frame's colours takes RGB and gives RGBA, not RGB into RGB"
    );
    assert_eq!(
        [
            Layout::Grey,
            Layout::GreyAlpha,
            Layout::Rgb,
            Layout::Rgba,
            Layout::Cmyk
        ]
        .map(Layout::word),
        ["grey", "grey and alpha", "RGB", "RGBA", "CMYK"]
    );
    // The engine's refusal of the samples, which a frame's own buffers
    // never meet, is said with the engine's reason beneath it.
    let engine = Unconverted::from(Unusable::Large { bytes: 1 });
    assert_eq!(engine.to_string(), "the engine refused the frame's samples");
    assert!(std::error::Error::source(&engine).is_some());
}

/// Verifies: REQ-COLOUR-5. Technique: partition, boundary. Oracle:
/// specification: a plane that does not hold its rows -- each of the
/// three, short by a sample, with a stride under its width, or a stride
/// whose rows pass the end of memory -- is refused, naming which.
#[test]
fn planes_that_do_not_hold_their_rows_are_refused_by_name() {
    let eight =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 8).expect("8 bits");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let luma = [16_u8; 16];
    let chroma = [128_u8; 4];
    let whole = planes(
        4,
        4,
        Subsampling::Chroma420,
        ChromaLocation::Left,
        [&luma, &chroma, &chroma],
    );
    let short = [16_u8; 15];
    let refusal = rgb_of_planes(
        &Planes {
            luma: Plane {
                samples: &short,
                stride: 4,
            },
            ..whole
        },
        &eight,
        &into_srgb,
    )
    .expect_err("a luma sample short");
    assert_eq!(
        refusal.to_string(),
        "the luma plane of 15 samples at a stride of 4 does not hold 4 rows of 4"
    );
    let narrow_stride = Planes {
        cb: Plane {
            samples: &chroma,
            stride: 1,
        },
        ..whole
    };
    assert!(matches!(
        rgb_of_planes(&narrow_stride, &eight, &into_srgb),
        Err(Unconverted::Plane {
            plane: "Cb",
            stride: 1,
            width: 2,
            rows: 2,
            ..
        })
    ));
    let three = [128_u8; 3];
    let short_cr = Planes {
        cr: Plane {
            samples: &three,
            stride: 2,
        },
        ..whole
    };
    assert!(matches!(
        rgb_of_planes(&short_cr, &eight, &into_srgb),
        Err(Unconverted::Plane {
            plane: "Cr",
            samples: 3,
            ..
        })
    ));
    let huge = Planes {
        luma: Plane {
            samples: &luma,
            stride: usize::MAX,
        },
        ..whole
    };
    assert!(matches!(
        rgb_of_planes(&huge, &eight, &into_srgb),
        Err(Unconverted::Plane { plane: "luma", .. })
    ));
}

/// Verifies: REQ-COLOUR-5. Technique: boundary. Oracle: specification: a
/// frame of no pixel -- no column or no row -- is no sample, whatever its
/// planes hold; a frame of one pixel is one, its chroma its own.
#[test]
fn a_frame_of_no_pixel_is_no_sample() {
    let conversion =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Full, 8).expect("BT.709");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    for (width, height) in [(0, 4), (4, 0), (0, 0)] {
        let empty = planes(
            width,
            height,
            Subsampling::Chroma420,
            ChromaLocation::Centre,
            [&[], &[], &[]],
        );
        let rgb = rgb_of_planes::<u8>(&empty, &conversion, &into_srgb).expect("no pixel");
        assert!(rgb.is_empty(), "{width} by {height}: {rgb:?}");
    }
    let one = planes(
        1,
        1,
        Subsampling::Chroma420,
        ChromaLocation::Bottom,
        [&[255_u8], &[128], &[128]],
    );
    let white = rgb_of_planes(&one, &conversion, &into_srgb).expect("one pixel");
    assert!(
        white.iter().all(|&sample| sample >= 65_535 - 64),
        "{white:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COLOUR-5. Technique: property. Oracle: invariant: a
    /// frame's samples come from a decoder of a file anybody may send, so
    /// any planes -- any size, stride, subsampling, location and samples,
    /// at any depth -- are converted into three samples a pixel or refused
    /// as a plane that does not hold its rows, never a panic.
    #[test]
    fn any_planes_are_converted_or_refused(
        width in 0_usize..9,
        height in 0_usize..9,
        strides in proptest::prelude::any::<[u8; 3]>(),
        subsampling in select(vec![Subsampling::Chroma420, Subsampling::Chroma422, Subsampling::Chroma444]),
        location in select(ChromaLocation::ALL.to_vec()),
        bits in FEWEST_SAMPLE_BITS..=MOST_SAMPLE_BITS,
        samples in vec(proptest::prelude::any::<u16>(), 0..96),
    ) {
        let conversion = YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, bits)
            .expect("BT.709");
        let into_srgb = transform(&srgb_coded(), &Profile::srgb());
        let plane = |at: usize| Plane {
            samples: &samples[..],
            stride: usize::from(strides[at] % 12),
        };
        let planes = Planes {
            width,
            height,
            subsampling,
            location,
            luma: plane(0),
            cb: plane(1),
            cr: plane(2),
        };
        match rgb_of_planes(&planes, &conversion, &into_srgb) {
            Ok(rgb) => prop_assert_eq!(rgb.len(), width * height * 3),
            Err(refusal) => prop_assert!(matches!(refusal, Unconverted::Plane { .. }), "{:?}", refusal),
        }
    }
}
