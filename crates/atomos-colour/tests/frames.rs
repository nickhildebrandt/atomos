// SPDX-License-Identifier: Apache-2.0

//! A frame's planes made RGB on the processor, held through the crate's
//! interface: bars of 8- and 10-bit frames at 4:2:0 and 4:2:2 come out as
//! their colours, the transform between the frame's profile and the
//! caller's is applied in linear light, and planes that cannot be
//! converted are refused by what is wrong with them.

use atomos_colour::{
    FEWEST_SAMPLE_BITS, MOST_SAMPLE_BITS, Profile, Transform, Unconverted, Unusable,
    YcbcrConversion, rgb_of_planes,
};
use atomos_raster::{
    Alpha, Channels, ChromaLocation, CodePoints, Colour, ColourPrimaries, Form, Layout,
    MatrixCoefficients, Planar, Plane, Raster, Refused, Sample, SampleRange, Significant,
    Subsampling, TransferCharacteristics,
};
use proptest::collection::vec;
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};
use proptest::sample::select;

/// The transform from `source` into `target`, RGB to RGB in sixteen bits.
fn transform(source: &Profile, target: &Profile) -> Transform<u16> {
    source
        .transform_16bit(Channels::Rgb, target, Channels::Rgb)
        .expect("RGB into RGB")
}

/// BT.709's primaries with sRGB's transfer: sRGB itself, as H.273's code
/// points name it.
fn srgb_coded() -> Profile {
    Profile::coded(ColourPrimaries::Bt709, TransferCharacteristics::Srgb)
        .expect("BT.709 with sRGB's transfer")
}

/// The code points of a frame of `matrix` and `range` in BT.709's
/// primaries with sRGB's transfer.
fn code_points(matrix: MatrixCoefficients, range: SampleRange) -> CodePoints {
    CodePoints {
        primaries: ColourPrimaries::Bt709,
        transfer: TransferCharacteristics::Srgb,
        matrix,
        range,
    }
}

/// Sixteen-bit samples of `bits` significant bits.
fn sixteen_bits(bits: u8) -> Sample {
    Sample::U16(Significant::new(bits).expect("9 to 16 bits"))
}

/// The form of a frame `width` by `height` of three planes of Y'CbCr, its
/// chroma subsampled by `subsampling` and sited at `siting`, of `sample`s
/// and `points`.
fn form_of(
    width: usize,
    height: usize,
    subsampling: Subsampling,
    siting: ChromaLocation,
    sample: Sample,
    points: CodePoints,
) -> Form {
    Form {
        width: u32::try_from(width).expect("a small frame"),
        height: u32::try_from(height).expect("a small frame"),
        layout: Layout::Planar(Planar {
            subsampling,
            siting,
            alpha: false,
        }),
        sample,
        alpha: Alpha::None,
        colour: Colour::CodePoints(points),
    }
}

/// `codes` as the bytes of samples: eight bits each, or sixteen
/// little-endian where `wide`.
fn sample_bytes(codes: &[u16], wide: bool) -> Vec<u8> {
    if wide {
        codes.iter().flat_map(|code| code.to_le_bytes()).collect()
    } else {
        codes
            .iter()
            .map(|&code| u8::try_from(code).expect("an eight-bit code"))
            .collect()
    }
}

/// The raster of `form` whose three planes of `codes` are packed at their
/// widths.
fn frame_raster(form: Form, codes: [&[u16]; 3]) -> Raster<'static> {
    let wide = form.sample != Sample::U8;
    let planes = codes
        .iter()
        .enumerate()
        .map(|(index, codes)| {
            let (_, row) = form.packed_plane(index).expect("a small plane");
            Plane::new(sample_bytes(codes, wide), row)
        })
        .collect();
    Raster::new(form, planes).expect("planes that hold the frame")
}

/// A frame of `bars`, each `bar` pixels wide and `height` high, its chroma
/// subsampled by `subsampling`: each bar's Y, Cb and Cr, the chroma taken
/// from the bar at each chroma sample's first luma column.
fn frame(
    bars: &[[u16; 3]],
    bar: usize,
    height: usize,
    subsampling: Subsampling,
) -> (usize, [Vec<u16>; 3]) {
    let width = bars.len() * bar;
    let [across, _] = subsampling.factors();
    let [chroma_width, chroma_height] = subsampling.chroma_size(width, height);
    let luma = (0..height)
        .flat_map(|_| (0..width).map(|x| bars[x / bar][0]))
        .collect();
    let chroma = |at: usize| -> Vec<u16> {
        (0..chroma_height)
            .flat_map(|_| (0..chroma_width).map(|x| bars[x * across / bar][at]))
            .collect()
    };
    (width, [luma, chroma(1), chroma(2)])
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
    let (width, [luma, cb, cr]) = frame(&codes, 4, height, Subsampling::Chroma420);
    let conversion =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 8).expect("BT.709");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let points = code_points(MatrixCoefficients::Bt709, SampleRange::Limited);
    for location in ChromaLocation::ALL {
        let form = form_of(
            width,
            height,
            Subsampling::Chroma420,
            location,
            Sample::U8,
            points,
        );
        let raster = frame_raster(form, [&luma, &cb, &cr]);
        let rgb = rgb_of_planes(&raster, &conversion, &into_srgb).expect("converted");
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
    let (width, [luma, cb, cr]) = frame(&codes, 2, height, Subsampling::Chroma422);
    let conversion = YcbcrConversion::new(
        MatrixCoefficients::Bt2020NonConstant,
        SampleRange::Limited,
        10,
    )
    .expect("BT.2020");
    let bt2020 = Profile::coded(ColourPrimaries::Bt2020, TransferCharacteristics::Srgb)
        .expect("BT.2020 with sRGB's transfer");
    let into_srgb = transform(&bt2020, &Profile::srgb());
    let points = CodePoints {
        primaries: ColourPrimaries::Bt2020,
        transfer: TransferCharacteristics::Srgb,
        matrix: MatrixCoefficients::Bt2020NonConstant,
        range: SampleRange::Limited,
    };
    let form = form_of(
        width,
        height,
        Subsampling::Chroma422,
        ChromaLocation::Left,
        sixteen_bits(10),
        points,
    );
    let raster = frame_raster(form, [&luma, &cb, &cr]);
    let rgb = rgb_of_planes(&raster, &conversion, &into_srgb).expect("converted");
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
/// green, blue and red at 4:4:4, and refused subsampled at 4:2:2, 4:2:0,
/// 4:1:1 and 4:4:0.
#[test]
fn the_identity_s_planes_are_green_blue_and_red_whole() {
    let identity = YcbcrConversion::new(MatrixCoefficients::Identity, SampleRange::Full, 8)
        .expect("the identity");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let points = code_points(MatrixCoefficients::Identity, SampleRange::Full);
    let whole = form_of(
        1,
        1,
        Subsampling::Chroma444,
        ChromaLocation::Left,
        Sample::U8,
        points,
    );
    let whole = frame_raster(whole, [&[255], &[0], &[0]]);
    let green = rgb_of_planes(&whole, &identity, &into_srgb).expect("4:4:4");
    assert!(
        green[0] <= 64 && green[1] >= 65_535 - 64 && green[2] <= 64,
        "{green:?}"
    );
    for subsampling in Subsampling::ALL
        .into_iter()
        .filter(|&subsampling| subsampling != Subsampling::Chroma444)
    {
        let [chroma_width, chroma_height] = subsampling.chroma_size(4, 2);
        let chroma = vec![0; chroma_width * chroma_height];
        let form = form_of(4, 2, subsampling, ChromaLocation::Left, Sample::U8, points);
        let halved = frame_raster(form, [&[0; 8], &chroma, &chroma]);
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
/// every plane but its last padded by samples of their own come out the
/// same.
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
        let mut rows: Vec<u8> = samples
            .chunks(columns)
            .flat_map(|row| {
                row.iter()
                    .copied()
                    .chain(std::iter::repeat_n(0xA5, padding))
            })
            .collect();
        rows.truncate(rows.len() - padding);
        rows
    };
    let luma = packed(width, height, 3);
    let cb = packed(chroma_width, chroma_height, 101);
    let cr = packed(chroma_width, chroma_height, 211);
    let conversion =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 8).expect("BT.709");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let form = form_of(
        width,
        height,
        Subsampling::Chroma420,
        ChromaLocation::Centre,
        Sample::U8,
        code_points(MatrixCoefficients::Bt709, SampleRange::Limited),
    );
    let whole = Raster::new(
        form.clone(),
        vec![
            Plane::new(luma.as_slice(), width),
            Plane::new(cb.as_slice(), chroma_width),
            Plane::new(cr.as_slice(), chroma_width),
        ],
    )
    .expect("packed planes");
    let expected = rgb_of_planes(&whole, &conversion, &into_srgb).expect("packed");
    let strided = Raster::new(
        form,
        vec![
            Plane::new(padded(&luma, width, 3), width + 3),
            Plane::new(padded(&cb, chroma_width, 2), chroma_width + 2),
            Plane::new(padded(&cr, chroma_width, 5), chroma_width + 5),
        ],
    )
    .expect("padded planes");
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
    let form = form_of(
        4,
        4,
        Subsampling::Chroma420,
        ChromaLocation::Left,
        Sample::U8,
        code_points(MatrixCoefficients::Bt709, SampleRange::Limited),
    );
    let whole = frame_raster(form, [&[16; 16], &[128; 4], &[128; 4]]);
    let narrow = rgb_of_planes(&whole, &ten, &into_srgb).expect_err("eight bits held");
    assert!(matches!(narrow, Unconverted::Samples { held: 8, bits: 10 }));
    assert_eq!(
        narrow.to_string(),
        "samples of 8 bits are not of the conversion's depth of 10"
    );
    let rgba = Profile::srgb()
        .transform_16bit(Channels::Rgb, &Profile::srgb(), Channels::Rgba)
        .expect("RGB into RGBA");
    let layouts = rgb_of_planes(&whole, &eight, &rgba).expect_err("RGBA given");
    assert!(matches!(
        layouts,
        Unconverted::Layouts {
            from: Channels::Rgb,
            to: Channels::Rgba
        }
    ));
    assert_eq!(
        layouts.to_string(),
        "the transform of the frame's colours takes RGB and gives RGBA, not RGB into RGB"
    );
    assert_eq!(
        [
            Channels::Grey,
            Channels::GreyAlpha,
            Channels::Rgb,
            Channels::Rgba,
            Channels::Cmyk
        ]
        .map(|channels| channels.to_string()),
        ["grey", "grey and alpha", "RGB", "RGBA", "CMYK"]
    );
    // The engine's refusal of the samples, which a frame's own buffers
    // never meet, is said with the engine's reason beneath it.
    let engine = Unconverted::from(Unusable::Large { bytes: 1 });
    assert_eq!(engine.to_string(), "the engine refused the frame's samples");
    assert!(std::error::Error::source(&engine).is_some());
}

/// Verifies: REQ-COLOUR-5. Technique: partition. Oracle: specification: a
/// raster that is no three planes of the conversion's integers -- one
/// interleaved plane, planes of floats, planes with an alpha plane -- is
/// refused as the raster, naming its layout and samples; planes of ten
/// significant bits are refused by an eight-bit conversion as samples of
/// another depth.
#[test]
fn a_raster_of_no_planes_of_the_conversion_s_integers_is_refused() {
    let eight =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, 8).expect("8 bits");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let points = code_points(MatrixCoefficients::Bt709, SampleRange::Limited);
    let rgb = Form {
        width: 2,
        height: 2,
        layout: Layout::Interleaved(Channels::Rgb),
        sample: Sample::U8,
        alpha: Alpha::None,
        colour: Colour::SRGB,
    };
    let interleaved = Raster::packed(rgb, vec![0_u8; 12]).expect("RGB");
    let refusal = rgb_of_planes(&interleaved, &eight, &into_srgb).expect_err("interleaved");
    assert!(
        matches!(
            refusal,
            Unconverted::Raster {
                layout: Layout::Interleaved(Channels::Rgb),
                sample: Sample::U8
            }
        ),
        "{refusal:?}"
    );
    assert_eq!(
        refusal.to_string(),
        "the raster is no planes of Y'CbCr of the conversion's depth: interleaved RGB, 8-bit \
         integers"
    );
    for float in [Sample::F16, Sample::F32] {
        let floats = form_of(
            2,
            2,
            Subsampling::Chroma444,
            ChromaLocation::Left,
            float,
            points,
        );
        let total = floats.packed_length().expect("a small raster");
        let floats = Raster::packed(floats, vec![0_u8; total]).expect("planes of floats");
        let refusal = rgb_of_planes(&floats, &eight, &into_srgb).expect_err("floats");
        assert!(
            matches!(refusal, Unconverted::Raster { sample, .. } if sample == float),
            "{refusal:?}"
        );
    }
    let layout = Layout::Planar(Planar {
        subsampling: Subsampling::Chroma444,
        siting: ChromaLocation::Left,
        alpha: true,
    });
    let alpha = Form {
        layout,
        alpha: Alpha::Straight,
        ..form_of(
            2,
            2,
            Subsampling::Chroma444,
            ChromaLocation::Left,
            Sample::U8,
            points,
        )
    };
    let alpha = Raster::packed(alpha, vec![0_u8; 16]).expect("planes and alpha");
    let refusal = rgb_of_planes(&alpha, &eight, &into_srgb).expect_err("an alpha plane");
    assert!(
        matches!(refusal, Unconverted::Raster { layout: refused, sample: Sample::U8 } if refused == layout),
        "{refusal:?}"
    );
    let ten = form_of(
        2,
        2,
        Subsampling::Chroma420,
        ChromaLocation::Left,
        sixteen_bits(10),
        points,
    );
    let ten = frame_raster(ten, [&[64; 4], &[512], &[512]]);
    let refusal = rgb_of_planes(&ten, &eight, &into_srgb).expect_err("ten bits");
    assert!(
        matches!(refusal, Unconverted::Samples { held: 10, bits: 8 }),
        "{refusal:?}"
    );
}

/// The refusal of a raster of `form` held by `planes`, each its bytes and
/// its stride; none where it is made.
fn refusal_of(form: &Form, planes: [(&[u8], usize); 3]) -> Option<Refused> {
    let planes = planes
        .into_iter()
        .map(|(bytes, stride)| Plane::new(bytes, stride))
        .collect();
    Raster::new(form.clone(), planes).err()
}

/// Verifies: REQ-COLOUR-5, REQ-COLOUR-6. Technique: partition, boundary.
/// Oracle: specification: planes that do not hold their rows -- each of
/// the three, short by a sample, with a stride under its width, or a
/// stride whose rows pass the end of memory -- make no raster to convert,
/// refused naming the plane.
#[test]
fn planes_that_do_not_hold_their_rows_are_refused_by_name() {
    let form = form_of(
        4,
        4,
        Subsampling::Chroma420,
        ChromaLocation::Left,
        Sample::U8,
        code_points(MatrixCoefficients::Bt709, SampleRange::Limited),
    );
    let luma = [16_u8; 16];
    let chroma = [128_u8; 4];
    assert_eq!(
        refusal_of(&form, [(&luma, 4), (&chroma, 2), (&chroma, 2)]),
        None
    );
    assert_eq!(
        refusal_of(&form, [(&luma[..15], 4), (&chroma, 2), (&chroma, 2)]),
        Some(Refused::Length {
            plane: 0,
            length: 15,
            expected: Some(16)
        })
    );
    assert_eq!(
        refusal_of(&form, [(&luma, 4), (&chroma, 1), (&chroma, 2)]),
        Some(Refused::Stride {
            plane: 1,
            stride: 1,
            row: 2
        })
    );
    assert_eq!(
        refusal_of(&form, [(&luma, 4), (&chroma, 2), (&chroma[..3], 2)]),
        Some(Refused::Length {
            plane: 2,
            length: 3,
            expected: Some(4)
        })
    );
    assert_eq!(
        refusal_of(&form, [(&luma, usize::MAX), (&chroma, 2), (&chroma, 2)]),
        Some(Refused::Length {
            plane: 0,
            length: 16,
            expected: None
        })
    );
}

/// Verifies: REQ-COLOUR-5, REQ-COLOUR-7. Technique: boundary. Oracle:
/// specification: a frame of no pixel -- no column or no row -- is no
/// raster, refused by its size whatever its planes hold, so it is never
/// converted; a frame of one pixel is one, its chroma its own.
#[test]
fn a_frame_of_no_pixel_is_no_raster_and_of_one_pixel_one() {
    let conversion =
        YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Full, 8).expect("BT.709");
    let into_srgb = transform(&srgb_coded(), &Profile::srgb());
    let points = code_points(MatrixCoefficients::Bt709, SampleRange::Full);
    for (width, height) in [(0, 4), (4, 0), (0, 0)] {
        let empty = form_of(
            width,
            height,
            Subsampling::Chroma420,
            ChromaLocation::Centre,
            Sample::U8,
            points,
        );
        assert_eq!(
            refusal_of(&empty, [(&[], 1), (&[], 1), (&[], 1)]),
            Some(Refused::Size {
                width: u32::try_from(width).expect("small"),
                height: u32::try_from(height).expect("small")
            })
        );
    }
    let one = form_of(
        1,
        1,
        Subsampling::Chroma420,
        ChromaLocation::Bottom,
        Sample::U8,
        points,
    );
    let one = frame_raster(one, [&[255], &[128], &[128]]);
    let white = rgb_of_planes(&one, &conversion, &into_srgb).expect("one pixel");
    assert!(
        white.iter().all(|&sample| sample >= 65_535 - 64),
        "{white:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COLOUR-5, REQ-COLOUR-6. Technique: property. Oracle:
    /// invariant: a frame's samples come from a decoder of a file anybody
    /// may send, so any planes -- any size, stride, subsampling, location
    /// and bytes, at any depth -- either hold their rows, and the raster is
    /// converted into three samples a pixel, or are refused as a stride or
    /// a length that does not hold them, never a panic; planes laid to hold
    /// their rows are always a raster.
    #[test]
    fn any_planes_are_converted_or_refused(
        width in 1_usize..9,
        height in 1_usize..9,
        strides in any::<[u8; 3]>(),
        fit in any::<bool>(),
        subsampling in select(Subsampling::ALL.to_vec()),
        location in select(ChromaLocation::ALL.to_vec()),
        bits in FEWEST_SAMPLE_BITS..=MOST_SAMPLE_BITS,
        bytes in vec(any::<u8>(), 0..192),
    ) {
        let conversion = YcbcrConversion::new(MatrixCoefficients::Bt709, SampleRange::Limited, bits)
            .expect("BT.709");
        let into_srgb = transform(&srgb_coded(), &Profile::srgb());
        let sample = if bits == 8 { Sample::U8 } else { sixteen_bits(bits) };
        let points = code_points(MatrixCoefficients::Bt709, SampleRange::Limited);
        let form = form_of(width, height, subsampling, location, sample, points);
        let planes = (0..3)
            .map(|index| {
                if fit {
                    let (_, row) = form.packed_plane(index).expect("a small plane");
                    let [_, rows] = form.layout.plane_size(index, width, height);
                    let stride = row + usize::from(strides[index] % 4) * sample.bytes();
                    let length = (rows - 1) * stride + row;
                    let laid: Vec<u8> = bytes.iter().copied().chain(std::iter::repeat(0x5A)).take(length).collect();
                    Plane::new(laid, stride)
                } else {
                    Plane::new(bytes.as_slice(), usize::from(strides[index] % 24))
                }
            })
            .collect();
        match Raster::new(form, planes) {
            Ok(raster) => match rgb_of_planes(&raster, &conversion, &into_srgb) {
                Ok(rgb) => prop_assert_eq!(rgb.len(), width * height * 3),
                Err(refusal) => prop_assert!(false, "{:?}", refusal),
            },
            Err(refusal) => {
                prop_assert!(!fit, "laid to hold their rows: {:?}", refusal);
                prop_assert!(
                    matches!(refusal, Refused::Stride { .. } | Refused::Length { .. }),
                    "{:?}",
                    refusal
                );
            }
        }
    }
}
