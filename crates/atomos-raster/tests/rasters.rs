// SPDX-License-Identifier: Apache-2.0

//! The one description of pixels in memory, held through its interface: a
//! raster made only where its planes hold its form exactly, at every
//! layout, sample and subsampling, and refused by name otherwise; the
//! bounds of its size, its samples, its colourants, its alpha and its
//! colour; a region of it as a view of its rows; the closed forms of a
//! colour held to their bounds; an animation's frames refused past the
//! most, the budget and the canvas; and ITU-T H.273's code points read by
//! their numbers.

use std::sync::Arc;
use std::time::Duration;

use atomos_raster::{
    Alpha, Animation, Channels, ChromaLocation, Chromaticities, Chromaticity, ClosedForm,
    CodePoints, Colour, ColourPrimaries, Colourants, Curve, Form, Frame, LONGEST_SIDE, Layout,
    MOST_CURVE_ENTRIES, MOST_FRAMES, MOST_PIXELS, MOST_TABLE_SIDE, MatrixCoefficients, Planar,
    Plane, Raster, Refused, Region, Reserved, Sample, SampleRange, Significant, Subsampling, Table,
    Transfer, TransferCharacteristics, bounded,
};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};
use proptest::sample::select;

/// BT.709's code points of Y'CbCr in limited range, as a video frame says
/// them.
const BT709_LIMITED: CodePoints = CodePoints {
    primaries: ColourPrimaries::Bt709,
    transfer: TransferCharacteristics::Bt709,
    matrix: MatrixCoefficients::Bt709,
    range: SampleRange::Limited,
};

/// The channels of `count` colourants, 1 to 32.
fn colourants(count: u8) -> Channels {
    Channels::Colourants(Colourants::new(count).expect("1 to 32 colourants"))
}

/// Planes of Y'CbCr subsampled by `subsampling`, an alpha plane after them
/// where `alpha`.
fn ycbcr(subsampling: Subsampling, alpha: bool) -> Layout {
    Layout::Planar(Planar {
        subsampling,
        siting: ChromaLocation::Left,
        alpha,
    })
}

/// Every layout: each order of grey and colour, CMYK, one, five and 32
/// colourants, and planes of Y'CbCr at each subsampling with an alpha
/// plane and without.
fn layouts() -> Vec<Layout> {
    let interleaved = Channels::ORDERS
        .into_iter()
        .chain([Channels::Cmyk, colourants(1), colourants(5), colourants(32)])
        .map(Layout::Interleaved);
    let planes = Subsampling::ALL
        .into_iter()
        .flat_map(|subsampling| [ycbcr(subsampling, false), ycbcr(subsampling, true)]);
    interleaved.chain(planes).collect()
}

/// Every kind of sample: eight bits, sixteen of 9, 10 and 16 significant
/// bits, and both floats.
fn samples() -> Vec<Sample> {
    let significant = |bits| Sample::U16(Significant::new(bits).expect("9 to 16 bits"));
    vec![
        Sample::U8,
        significant(9),
        significant(10),
        Sample::U16_WHOLE,
        Sample::F16,
        Sample::F32,
    ]
}

/// The bytes of a sample, by the specification: one of eight bits, two of
/// sixteen and of a half float, four of a single float.
fn sample_width(sample: Sample) -> usize {
    match sample {
        Sample::U8 => 1,
        Sample::U16(_) | Sample::F16 => 2,
        Sample::F32 => 4,
    }
}

/// The samples of a pixel of `channels`, by the specification.
fn channel_count(channels: Channels) -> usize {
    match channels {
        Channels::Grey => 1,
        Channels::GreyAlpha => 2,
        Channels::Rgb | Channels::Bgr => 3,
        Channels::Rgba | Channels::Bgra | Channels::Argb | Channels::Abgr | Channels::Cmyk => 4,
        Channels::Colourants(colourants) => usize::from(colourants.count()),
    }
}

/// Whether `layout` carries an alpha, by the specification.
fn carries_alpha(layout: Layout) -> bool {
    match layout {
        Layout::Interleaved(channels) => matches!(
            channels,
            Channels::GreyAlpha | Channels::Rgba | Channels::Bgra | Channels::Argb | Channels::Abgr
        ),
        Layout::Planar(planar) => planar.alpha,
    }
}

/// The planes of `layout`: one interleaved; Y', Cb and Cr, and an alpha
/// plane where it has one.
fn plane_count(layout: Layout) -> usize {
    match layout {
        Layout::Interleaved(_) => 1,
        Layout::Planar(planar) => 3 + usize::from(planar.alpha),
    }
}

/// The samples across and the rows of the plane `plane` of a raster of
/// `layout` `width` by `height`, by the specification: an interleaved
/// plane's samples are its pixels' channels; a chroma plane's sides are
/// the luma's divided by the subsampling's factors -- 4:4:4 one each way,
/// 4:2:2 two across, 4:2:0 two each way, 4:1:1 four across, 4:4:0 two
/// down -- and rounded up, as H.273 rounds them; the luma and alpha planes
/// are the raster's size.
fn sides(layout: Layout, plane: usize, width: usize, height: usize) -> [usize; 2] {
    match layout {
        Layout::Interleaved(channels) => [width * channel_count(channels), height],
        Layout::Planar(planar) if plane == 1 || plane == 2 => {
            let [across, down] = match planar.subsampling {
                Subsampling::Chroma444 => [1, 1],
                Subsampling::Chroma422 => [2, 1],
                Subsampling::Chroma420 => [2, 2],
                Subsampling::Chroma411 => [4, 1],
                Subsampling::Chroma440 => [1, 2],
            };
            [width.div_ceil(across), height.div_ceil(down)]
        }
        Layout::Planar(_) => [width, height],
    }
}

/// A side of a raster as an index.
fn index(side: u32) -> usize {
    usize::try_from(side).expect("a side within the address space")
}

/// The bytes of a row and the rows of every plane of a raster of `form`,
/// by [`sides`].
fn packed_sizes(form: &Form) -> Vec<(usize, usize)> {
    (0..plane_count(form.layout))
        .map(|plane| {
            let [samples, rows] = sides(form.layout, plane, index(form.width), index(form.height));
            (samples * sample_width(form.sample), rows)
        })
        .collect()
}

/// BT.709's primaries and the white of D65 (ITU-R BT.709-6 table 1).
fn bt709_chromaticities() -> Chromaticities {
    let at = |x, y| Chromaticity::new(x, y).expect("inside the diagram");
    Chromaticities {
        red: at(0.64, 0.33),
        green: at(0.30, 0.60),
        blue: at(0.15, 0.06),
        white: at(0.3127, 0.329),
    }
}

/// sRGB's closed form: BT.709's primaries and D65's white, sRGB's named
/// transfer.
fn srgb_closed() -> Colour {
    Colour::closed(ClosedForm::Curves {
        primaries: bt709_chromaticities(),
        transfer: Transfer::Named(TransferCharacteristics::Srgb),
    })
    .expect("sRGB's closed form")
}

/// A colour that describes the samples of `layout`: none of its own beside
/// inks, BT.709's code points beside planes of Y'CbCr, sRGB's beside grey
/// and colour.
fn colour_of(layout: Layout) -> Colour {
    match layout {
        Layout::Interleaved(Channels::Cmyk | Channels::Colourants(_)) => Colour::Unstated,
        Layout::Interleaved(_) => Colour::SRGB,
        Layout::Planar(_) => Colour::CodePoints(BT709_LIMITED),
    }
}

/// Whether `colour` can describe the samples of `layout`, by the
/// specification: code points beside planes of Y'CbCr, none of its own
/// beside inks, and beside grey and colour anything but code points whose
/// matrix is not the identity.
fn describes(layout: Layout, colour: &Colour) -> bool {
    match layout {
        Layout::Planar(_) => matches!(colour, Colour::CodePoints(_)),
        Layout::Interleaved(Channels::Cmyk | Channels::Colourants(_)) => {
            *colour == Colour::Unstated
        }
        Layout::Interleaved(_) => !matches!(
            colour,
            Colour::CodePoints(points) if points.matrix != MatrixCoefficients::Identity
        ),
    }
}

/// The form of a raster `width` by `height` of `layout` and `sample`, its
/// alpha straight where the layout carries one and its colour one that
/// describes its samples.
fn form(width: u32, height: u32, layout: Layout, sample: Sample) -> Form {
    Form {
        width,
        height,
        layout,
        sample,
        alpha: if carries_alpha(layout) {
            Alpha::Straight
        } else {
            Alpha::None
        },
        colour: colour_of(layout),
    }
}

/// `length` bytes counting up from `seed`, round at 251, so that no two
/// planes' rows look alike.
fn counted(length: usize, seed: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from((at + seed) % 251).expect("below 251"))
        .collect()
}

/// A plane of `length` bytes of nought, its rows `stride` bytes apart.
fn zeros(length: usize, stride: usize) -> Plane<'static> {
    Plane::new(vec![0_u8; length], stride)
}

/// `bytes` split into the planes of `sizes` -- each plane's bytes of a row
/// and its rows -- every row but a plane's last followed by `padding`
/// bytes.
fn split(bytes: &[u8], sizes: &[(usize, usize)], padding: usize) -> Vec<Plane<'static>> {
    let mut rest = bytes;
    sizes
        .iter()
        .map(|&(row, rows)| {
            let (plane, after) = rest.split_at(row * rows);
            rest = after;
            let mut padded = Vec::new();
            for (at, line) in plane.chunks(row).enumerate() {
                if at > 0 {
                    padded.extend(std::iter::repeat_n(0xEE, padding));
                }
                padded.extend_from_slice(line);
            }
            Plane::new(padded, row + padding)
        })
        .collect()
}

/// Whether `source` refuses `region` as that region.
fn refuses(source: &Raster<'_>, region: Region) -> bool {
    source.region(region).err()
        == Some(Refused::Region {
            x: region.x,
            y: region.y,
            width: region.width,
            height: region.height,
        })
}

/// A raster of one grey pixel of eight bits, borrowed.
fn grey_pixel() -> Raster<'static> {
    let grey = form(1, 1, Layout::Interleaved(Channels::Grey), Sample::U8);
    let byte: &'static [u8] = &[0];
    Raster::packed(grey, byte).expect("a grey pixel")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COLOUR-6, REQ-COLOUR-7. Technique: property. Oracle:
    /// specification (the planes' sizes computed here from the layout, the
    /// subsampling's factors and H.273's rounding up): for any layout --
    /// CMYK and colourants among them -- any sample, any size, an alpha and
    /// a colour said rightly or wrongly, planes one too few, one too many or
    /// as many, each padded or not, a stride a byte short of its row or of
    /// no whole sample, a plane a byte short or long: a raster made has
    /// every plane ending where its last row ends and gives each row and no
    /// more; a raster refused is refused by one of the reasons that are
    /// there, naming the plane.
    #[test]
    fn a_raster_is_made_exactly_where_its_planes_hold_its_form(
        width in 1_usize..10,
        height in 1_usize..8,
        layout in select(layouts()),
        sample in select(samples()),
        alpha_said in 0_u8..8,
        colour_said in 0_u8..8,
        planes_said in 0_u8..8,
        paddings in any::<[u8; 5]>(),
        faults in any::<[u8; 5]>(),
    ) {
        let carried = carries_alpha(layout);
        let says = carried != (alpha_said == 0);
        let alpha = match (says, alpha_said % 2) {
            (false, _) => Alpha::None,
            (true, 0) => Alpha::Straight,
            (true, _) => Alpha::Premultiplied,
        };
        let colours = [Colour::SRGB, Colour::CodePoints(BT709_LIMITED), Colour::Unstated, srgb_closed()];
        let colour = colours.get(usize::from(colour_said)).cloned().unwrap_or_else(|| colour_of(layout));
        let mut reasons = Vec::new();
        if says != carried {
            reasons.push(Refused::Alpha);
        }
        if !describes(layout, &colour) {
            reasons.push(Refused::Colour);
        }
        let expected = plane_count(layout);
        let given = match planes_said {
            0 => expected - 1,
            1 => expected + 1,
            _ => expected,
        };
        if given != expected {
            reasons.push(Refused::Planes { expected, given });
        }
        let bytes = sample_width(sample);
        let mut planes = Vec::new();
        for plane in 0..given {
            let [samples, rows] = sides(layout, plane, width, height);
            let row = samples * bytes;
            let padding = usize::from(paddings[plane] % 3) * bytes;
            let fault = faults[plane] % 10;
            let stride = match fault {
                0 => row - 1,
                1 => row + padding + 1,
                _ => row + padding,
            };
            let whole = (rows - 1) * stride + row;
            let length = match fault {
                2 => whole - 1,
                3 => whole + 1,
                _ => whole,
            };
            if given == expected {
                if stride < row || stride % bytes != 0 {
                    reasons.push(Refused::Stride { plane, stride, row });
                } else if length != whole {
                    reasons.push(Refused::Length { plane, length, expected: Some(whole) });
                }
            }
            planes.push(Plane::new(counted(length, plane), stride));
        }
        let form = Form {
            width: u32::try_from(width).expect("a small width"),
            height: u32::try_from(height).expect("a small height"),
            layout,
            sample,
            alpha,
            colour,
        };
        match Raster::new(form, planes) {
            Ok(raster) => {
                prop_assert!(reasons.is_empty(), "made despite {:?}", reasons);
                for plane in 0..expected {
                    let [samples, rows] = sides(layout, plane, width, height);
                    let row = samples * bytes;
                    let held = &raster.planes()[plane];
                    prop_assert_eq!(held.bytes().len(), (rows - 1) * held.stride() + row);
                    for y in 0..rows {
                        prop_assert_eq!(raster.row(plane, y).map(<[u8]>::len), Some(row));
                    }
                    prop_assert!(raster.row(plane, rows).is_none());
                }
                prop_assert!(raster.row(expected, 0).is_none());
            }
            Err(refusal) => prop_assert!(reasons.contains(&refusal), "{:?} is none of {:?}", refusal, reasons),
        }
    }

    /// Verifies: REQ-COLOUR-10. Technique: property. Oracle: relation (four
    /// numbers in `cICP`'s order are the four code points each reads as, the
    /// first reserved one refused): any four numbers around the defined
    /// ones are code points that give the same numbers back, or are refused
    /// as the first of them H.273 reserves, in the order primaries,
    /// transfer, matrix and range.
    #[test]
    fn any_four_numbers_are_code_points_or_the_first_reserved(
        primaries in 0_u8..24,
        transfer in 0_u8..20,
        matrix in 0_u8..20,
        range in 0_u8..3,
    ) {
        let codes = [primaries, transfer, matrix, range];
        let first_reserved = ColourPrimaries::from_code(primaries).err()
            .or_else(|| TransferCharacteristics::from_code(transfer).err())
            .or_else(|| MatrixCoefficients::from_code(matrix).err())
            .or_else(|| SampleRange::from_code(range).err());
        match CodePoints::from_codes(codes) {
            Ok(points) => {
                prop_assert_eq!(first_reserved, None);
                prop_assert_eq!(points.codes(), codes);
            }
            Err(refusal) => prop_assert_eq!(Some(refusal), first_reserved),
        }
    }
}

/// Verifies: REQ-COLOUR-6. Technique: partition. Oracle: specification
/// (the planes laid one after another without padding): for every layout
/// and every sample, at one pixel, an odd size and an even one, a raster
/// packed from owned bytes, one packed from borrowed bytes and one made of
/// the planes split by hand are the same raster; its packed bytes are the
/// bytes it was made of, also where its rows are padded; it owns them
/// unchanged; and a byte fewer or more is refused as no length of its
/// planes.
#[test]
fn a_packed_raster_is_its_planes_one_after_another_for_every_layout() {
    for layout in layouts() {
        for sample in samples() {
            for (width, height) in [(1, 1), (3, 5), (6, 4)] {
                let form = form(width, height, layout, sample);
                let sizes = packed_sizes(&form);
                let total = sizes.iter().map(|(row, rows)| row * rows).sum::<usize>();
                assert_eq!(form.packed_length(), Some(total), "{form:?}");
                let bytes = counted(total, 7);
                let made = Raster::new(form.clone(), split(&bytes, &sizes, 0)).expect("split");
                let owned = Raster::packed(form.clone(), bytes.clone()).expect("owned bytes");
                let borrowed = Raster::packed(form.clone(), bytes.as_slice()).expect("borrowed");
                assert_eq!(owned, made, "{form:?}");
                assert_eq!(borrowed, made, "{form:?}");
                assert_eq!(made.packed_bytes(), bytes, "{form:?}");
                assert_eq!(borrowed.clone().into_owned(), owned, "{form:?}");
                let padding = 2 * sample_width(sample);
                let padded =
                    Raster::new(form.clone(), split(&bytes, &sizes, padding)).expect("padded rows");
                assert_eq!(padded.packed_bytes(), bytes, "{form:?}");
                assert_eq!(padded.packed_owned(), owned, "{form:?}");
                assert_eq!(owned.clone().into_packed_bytes(), bytes, "{form:?}");
                assert_eq!(padded.clone().into_packed_bytes(), bytes, "{form:?}");
                assert_eq!(
                    Raster::packed(form.clone(), &bytes[..total - 1]).err(),
                    Some(Refused::Length {
                        plane: 0,
                        length: total - 1,
                        expected: Some(total)
                    }),
                    "{form:?}"
                );
                let longer = [bytes.as_slice(), &[0]].concat();
                assert_eq!(
                    Raster::packed(form, longer).err(),
                    Some(Refused::Length {
                        plane: 0,
                        length: total + 1,
                        expected: Some(total)
                    })
                );
            }
        }
    }
}

/// Verifies: REQ-COLOUR-6. Technique: boundary. Oracle: specification: a
/// stride of a row and one of a sample's padding are taken; a stride a
/// byte short of a row, one of no whole sixteen-bit or float sample, and
/// planes other than the layout's are refused, naming the plane; a stride
/// whose rows pass the address space is refused as a plane of no length.
#[test]
fn a_stride_short_of_a_row_or_of_no_whole_sample_is_refused() {
    let rgb = form(3, 2, Layout::Interleaved(Channels::Rgb), Sample::U8);
    Raster::new(rgb.clone(), vec![zeros(18, 9)]).expect("a stride of a row");
    Raster::new(rgb.clone(), vec![zeros(19, 10)]).expect("a byte of padding");
    assert_eq!(
        Raster::new(rgb.clone(), vec![zeros(17, 8)]).err(),
        Some(Refused::Stride {
            plane: 0,
            stride: 8,
            row: 9
        })
    );
    let wide = form(2, 2, Layout::Interleaved(Channels::Rgb), Sample::U16_WHOLE);
    Raster::new(wide.clone(), vec![zeros(26, 14)]).expect("a sample of padding");
    for stride in [11, 13] {
        assert_eq!(
            Raster::new(wide.clone(), vec![zeros(stride + 12, stride)]).err(),
            Some(Refused::Stride {
                plane: 0,
                stride,
                row: 12
            })
        );
    }
    let floats = form(1, 2, ycbcr(Subsampling::Chroma444, false), Sample::F32);
    assert_eq!(
        Raster::new(floats, vec![zeros(8, 4), zeros(10, 6), zeros(8, 4)]).err(),
        Some(Refused::Stride {
            plane: 1,
            stride: 6,
            row: 4
        })
    );
    assert_eq!(
        Raster::new(rgb.clone(), Vec::new()).err(),
        Some(Refused::Planes {
            expected: 1,
            given: 0
        })
    );
    assert_eq!(
        Raster::new(rgb, vec![zeros(18, 9), zeros(18, 9)]).err(),
        Some(Refused::Planes {
            expected: 1,
            given: 2
        })
    );
    let grey = form(1, 2, Layout::Interleaved(Channels::Grey), Sample::U8);
    assert_eq!(
        Raster::new(grey, vec![zeros(2, usize::MAX)]).err(),
        Some(Refused::Length {
            plane: 0,
            length: 2,
            expected: None
        })
    );
}

/// Verifies: REQ-COLOUR-6. Technique: boundary. Oracle: specification
/// (H.273 clause 8.7, a chroma plane's sides rounded up): a 4:2:0 raster of
/// five by three luma samples has chroma planes of three by two, at eight
/// bits and sixteen; a chroma plane a byte short of that, one a byte past
/// its last row, and one of the sides rounded down are refused, naming the
/// plane.
#[test]
fn an_odd_4_2_0_raster_s_chroma_is_rounded_up_as_h_273_rounds_it() {
    let odd = form(5, 3, ycbcr(Subsampling::Chroma420, false), Sample::U8);
    let raster = Raster::new(odd.clone(), vec![zeros(15, 5), zeros(6, 3), zeros(6, 3)])
        .expect("chroma of three by two");
    assert_eq!(raster.row(1, 1).map(<[u8]>::len), Some(3));
    assert!(raster.row(1, 2).is_none());
    assert_eq!(
        Raster::new(odd.clone(), vec![zeros(15, 5), zeros(5, 3), zeros(6, 3)]).err(),
        Some(Refused::Length {
            plane: 1,
            length: 5,
            expected: Some(6)
        })
    );
    assert_eq!(
        Raster::new(odd.clone(), vec![zeros(15, 5), zeros(6, 3), zeros(7, 3)]).err(),
        Some(Refused::Length {
            plane: 2,
            length: 7,
            expected: Some(6)
        })
    );
    assert_eq!(
        Raster::new(odd, vec![zeros(15, 5), zeros(2, 2), zeros(2, 2)]).err(),
        Some(Refused::Stride {
            plane: 1,
            stride: 2,
            row: 3
        })
    );
    let wide = form(
        5,
        3,
        ycbcr(Subsampling::Chroma420, false),
        Sample::U16_WHOLE,
    );
    Raster::new(
        wide.clone(),
        vec![zeros(30, 10), zeros(12, 6), zeros(12, 6)],
    )
    .expect("sixteen-bit chroma of three by two");
    assert_eq!(
        Raster::new(wide, vec![zeros(30, 10), zeros(11, 6), zeros(12, 6)]).err(),
        Some(Refused::Length {
            plane: 1,
            length: 11,
            expected: Some(12)
        })
    );
}

/// Verifies: REQ-COLOUR-6. Technique: partition. Oracle: specification
/// (H.273 clause 8.7 and the subsamplings' factors, written here): a
/// raster of nine by five has chroma planes of nine by five at 4:4:4, five
/// by five at 4:2:2, five by three at 4:2:0, three by five at 4:1:1 and
/// nine by three at 4:4:0; one a row short is refused; and 1919 by 1081
/// rounds up the same way at each.
#[test]
fn each_subsampling_s_chroma_is_the_luma_s_sides_divided_and_rounded_up() {
    let expected = [
        (Subsampling::Chroma444, [9, 5]),
        (Subsampling::Chroma422, [5, 5]),
        (Subsampling::Chroma420, [5, 3]),
        (Subsampling::Chroma411, [3, 5]),
        (Subsampling::Chroma440, [9, 3]),
    ];
    for (subsampling, [across, down]) in expected {
        assert_eq!(subsampling.chroma_size(9, 5), [across, down]);
        assert_eq!(subsampling.chroma_size(1, 1), [1, 1]);
        let nine = form(9, 5, ycbcr(subsampling, false), Sample::U8);
        let chroma = across * down;
        assert_eq!(nine.packed_length(), Some(45 + 2 * chroma));
        let planes = vec![zeros(45, 9), zeros(chroma, across), zeros(chroma, across)];
        Raster::new(nine.clone(), planes).expect("chroma of the rounded sides");
        let short = chroma - across;
        assert_eq!(
            Raster::new(
                nine,
                vec![zeros(45, 9), zeros(chroma, across), zeros(short, across)]
            )
            .err(),
            Some(Refused::Length {
                plane: 2,
                length: short,
                expected: Some(chroma)
            }),
            "{subsampling:?}"
        );
    }
    assert_eq!(
        Subsampling::ALL.map(|subsampling| subsampling.chroma_size(1919, 1081)),
        [
            [1919, 1081],
            [960, 1081],
            [960, 541],
            [480, 1081],
            [1919, 541]
        ]
    );
    assert_eq!(
        Subsampling::ALL.map(Subsampling::factors),
        [[1, 1], [2, 1], [2, 2], [4, 1], [1, 2]]
    );
    assert_eq!(
        Subsampling::ALL.map(Subsampling::word),
        ["4:4:4", "4:2:2", "4:2:0", "4:1:1", "4:4:0"]
    );
}

/// Verifies: REQ-COLOUR-6. Technique: boundary. Oracle: specification: an
/// alpha plane after the planes of Y'CbCr is as large as the luma plane;
/// one a byte short, one of the chroma's size and a raster without it are
/// refused, naming the plane.
#[test]
fn an_alpha_plane_is_as_large_as_the_luma_plane() {
    let layout = ycbcr(Subsampling::Chroma420, true);
    assert_eq!(layout.planes(), 4);
    assert!(layout.has_alpha());
    let alpha = form(5, 3, layout, Sample::U8);
    let ycbcr_planes = || vec![zeros(15, 5), zeros(6, 3), zeros(6, 3)];
    let with = |plane: Plane<'static>| {
        let mut planes = ycbcr_planes();
        planes.push(plane);
        Raster::new(alpha.clone(), planes)
    };
    let raster = with(zeros(15, 5)).expect("an alpha plane of the luma's size");
    assert_eq!(raster.row(3, 2).map(<[u8]>::len), Some(5));
    assert_eq!(
        with(zeros(14, 5)).err(),
        Some(Refused::Length {
            plane: 3,
            length: 14,
            expected: Some(15)
        })
    );
    assert_eq!(
        with(zeros(6, 3)).err(),
        Some(Refused::Stride {
            plane: 3,
            stride: 3,
            row: 5
        })
    );
    assert_eq!(
        Raster::new(alpha.clone(), ycbcr_planes()).err(),
        Some(Refused::Planes {
            expected: 4,
            given: 3
        })
    );
}

/// Verifies: REQ-COLOUR-7. Technique: boundary. Oracle: specification: a
/// side of 65,535 pixels is a raster, across or down; a side of 65,536 or
/// of none is refused by its size, before any plane is looked at.
#[test]
fn a_side_outside_1_to_65_535_pixels_is_refused() {
    assert_eq!(LONGEST_SIDE, 65_535);
    let grey = Layout::Interleaved(Channels::Grey);
    for (width, height) in [(65_535, 1), (1, 65_535)] {
        let raster = Raster::packed(form(width, height, grey, Sample::U8), vec![7_u8; 65_535])
            .expect("a side of 65,535");
        assert_eq!(raster.packed_bytes().len(), 65_535);
        assert!(bounded(width, height));
    }
    for (width, height) in [
        (65_536, 1),
        (1, 65_536),
        (0, 1),
        (1, 0),
        (u32::MAX, u32::MAX),
    ] {
        let outside = form(width, height, grey, Sample::U8);
        assert_eq!(outside.checked(), Err(Refused::Size { width, height }));
        assert_eq!(
            Raster::packed(outside, Vec::<u8>::new()).err(),
            Some(Refused::Size { width, height })
        );
        assert!(!bounded(width, height), "{width} by {height}");
    }
}

/// Verifies: REQ-COLOUR-7. Technique: boundary. Oracle: specification
/// (2^28 pixels the most): 16,384 by 16,384 pixels and the longest side by
/// 4,096 are within the bounds, a row more of either is refused -- held by
/// the form alone, its planes refused as none, so that no gibibyte is
/// taken.
#[test]
fn more_than_2_28_pixels_are_refused() {
    assert_eq!(MOST_PIXELS, 1 << 28);
    let rgba = Layout::Interleaved(Channels::Rgba);
    for (width, height) in [(16_384, 16_384), (65_535, 4_096)] {
        let most = form(width, height, rgba, Sample::U8);
        assert_eq!(most.checked(), Ok(()));
        assert!(bounded(width, height));
        assert_eq!(
            Raster::new(most, Vec::new()).err(),
            Some(Refused::Planes {
                expected: 1,
                given: 0
            })
        );
        let past = form(width, height + 1, rgba, Sample::U8);
        assert_eq!(
            past.checked(),
            Err(Refused::Size {
                width,
                height: height + 1
            })
        );
        assert!(!bounded(width, height + 1));
    }
    assert_eq!(
        form(16_384, 16_384, rgba, Sample::U8).packed_length(),
        Some(1 << 30)
    );
    assert_eq!(
        form(16_384, 16_384, rgba, Sample::F32).packed_length(),
        Some(1 << 32)
    );
}

/// Verifies: REQ-COLOUR-7. Technique: boundary. Oracle: specification: a
/// sixteen-bit sample has 9 to 16 significant bits, 8 and 17 refused by
/// their number; a layout has 1 to 32 colourants, 0 and 33 refused by
/// theirs; each sample is as many bytes and bits as it says.
#[test]
fn significant_bits_outside_9_to_16_and_colourants_outside_1_to_32_are_refused() {
    assert_eq!((Significant::FEWEST, Significant::MOST), (9, 16));
    for bits in [0, 8, 17, 255] {
        assert_eq!(Significant::new(bits), Err(Refused::Significant { bits }));
    }
    for bits in [9, 10, 16] {
        let sample = Sample::U16(Significant::new(bits).expect("9 to 16 bits"));
        assert_eq!((sample.bits(), sample.bytes()), (bits, 2));
        assert!(!sample.float());
    }
    assert_eq!(Significant::WHOLE.bits(), 16);
    assert_eq!(
        [Sample::U8, Sample::F16, Sample::F32].map(|sample| (sample.bits(), sample.bytes())),
        [(8, 1), (16, 2), (32, 4)]
    );
    assert!(Sample::F16.float() && Sample::F32.float() && !Sample::U8.float());
    assert_eq!(Colourants::MOST, 32);
    for count in [0, 33, 255] {
        assert_eq!(Colourants::new(count), Err(Refused::Colourants { count }));
    }
    for count in [1, 5, 32] {
        let channels = colourants(count);
        assert_eq!(channels.count(), usize::from(count));
        assert_eq!((channels.alpha(), channels.colour()), (None, None));
    }
}

/// Verifies: REQ-COLOUR-7. Technique: partition. Oracle: specification: an
/// alpha said where the layout carries none, and none said where it
/// carries one, are refused as the alpha; straight and premultiplied alpha
/// are both an alpha said.
#[test]
fn an_alpha_the_layout_does_not_carry_or_leaves_unsaid_is_refused() {
    let interleaved = Layout::Interleaved;
    let cases = [
        (interleaved(Channels::Rgb), Alpha::None, true),
        (interleaved(Channels::Rgb), Alpha::Straight, false),
        (interleaved(Channels::Rgba), Alpha::None, false),
        (interleaved(Channels::Rgba), Alpha::Premultiplied, true),
        (interleaved(Channels::Argb), Alpha::Straight, true),
        (interleaved(Channels::GreyAlpha), Alpha::None, false),
        (interleaved(Channels::Cmyk), Alpha::Straight, false),
        (interleaved(colourants(5)), Alpha::Premultiplied, false),
        (ycbcr(Subsampling::Chroma420, true), Alpha::None, false),
        (
            ycbcr(Subsampling::Chroma420, true),
            Alpha::Premultiplied,
            true,
        ),
        (ycbcr(Subsampling::Chroma420, false), Alpha::Straight, false),
    ];
    for (layout, alpha, made) in cases {
        let said = Form {
            alpha,
            ..form(2, 2, layout, Sample::U8)
        };
        let expected = if made { Ok(()) } else { Err(Refused::Alpha) };
        assert_eq!(said.checked(), expected, "{layout:?} {alpha:?}");
    }
    let rgb = Form {
        alpha: Alpha::Straight,
        ..form(1, 1, interleaved(Channels::Rgb), Sample::U8)
    };
    assert_eq!(
        Raster::packed(rgb, vec![0_u8; 3]).err(),
        Some(Refused::Alpha)
    );
}

/// Verifies: REQ-COLOUR-7. Technique: partition. Oracle: specification: a
/// colour that cannot describe its samples is refused as the colour --
/// code points other than the identity's beside grey or RGB, any colour of
/// its own beside CMYK or colourants, a colour other than code points
/// beside planes of Y'CbCr -- and every other is taken, also when said
/// anew of a raster made.
#[test]
fn a_colour_that_cannot_describe_the_samples_is_refused() {
    let bt709 = Colour::CodePoints(BT709_LIMITED);
    let closed = srgb_closed();
    let unstated = Colour::Unstated;
    let colours = [
        Colour::SRGB,
        bt709.clone(),
        closed.clone(),
        unstated.clone(),
    ];
    let cases = [
        (
            Layout::Interleaved(Channels::Grey),
            [true, false, true, true],
        ),
        (
            Layout::Interleaved(Channels::Bgra),
            [true, false, true, true],
        ),
        (
            Layout::Interleaved(Channels::Cmyk),
            [false, false, false, true],
        ),
        (
            Layout::Interleaved(colourants(5)),
            [false, false, false, true],
        ),
        (
            ycbcr(Subsampling::Chroma420, false),
            [true, true, false, false],
        ),
    ];
    for (layout, taken) in cases {
        for (colour, made) in colours.iter().zip(taken) {
            let said = Form {
                colour: colour.clone(),
                ..form(2, 2, layout, Sample::U8)
            };
            let expected = if made { Ok(()) } else { Err(Refused::Colour) };
            assert_eq!(said.checked(), expected, "{layout:?} {colour:?}");
        }
    }
    let rgb = Raster::packed(
        form(1, 1, Layout::Interleaved(Channels::Rgb), Sample::U8),
        vec![1_u8, 2, 3],
    )
    .expect("an RGB pixel");
    assert_eq!(rgb.clone().with_colour(bt709).err(), Some(Refused::Colour));
    let anew = rgb.with_colour(closed.clone()).expect("a closed form");
    assert_eq!(anew.colour(), &closed);
    assert_eq!(anew.packed_bytes(), [1, 2, 3]);
    assert_eq!(Colour::SRGB.code_points(), Some(CodePoints::SRGB));
    assert_eq!((closed.code_points(), unstated.code_points()), (None, None));
}

/// Verifies: REQ-COLOUR-6, REQ-COLOUR-7. Technique: partition. Oracle:
/// specification: a CMYK raster and one of five sixteen-bit colourants,
/// their colour unstated, are made; with code points, or one byte short of
/// their plane, they are refused as any layout is.
#[test]
fn a_cmyk_and_a_five_colourant_raster_are_made_and_refused_as_any() {
    for (layout, sample, row) in [
        (Layout::Interleaved(Channels::Cmyk), Sample::U8, 12),
        (Layout::Interleaved(colourants(5)), Sample::U16_WHOLE, 30),
    ] {
        let inks = form(3, 2, layout, sample);
        assert_eq!(inks.colour, Colour::Unstated);
        let raster = Raster::packed(inks.clone(), counted(2 * row, 0)).expect("unstated inks");
        assert_eq!(raster.row(0, 1).map(<[u8]>::len), Some(row));
        assert_eq!((raster.layout(), raster.sample()), (layout, sample));
        assert_eq!(raster.alpha(), Alpha::None);
        let coded = Form {
            colour: Colour::SRGB,
            ..inks.clone()
        };
        assert_eq!(
            Raster::packed(coded, counted(2 * row, 0)).err(),
            Some(Refused::Colour)
        );
        assert_eq!(
            Raster::new(inks, vec![Plane::new(counted(2 * row - 1, 0), row)]).err(),
            Some(Refused::Length {
                plane: 0,
                length: 2 * row - 1,
                expected: Some(2 * row)
            })
        );
    }
}

/// Verifies: REQ-COLOUR-6. Technique: partition. Oracle: specification: a
/// region of a padded RGBA raster, of a 4:2:0 raster with an alpha plane
/// and of a 4:1:1 one is a view whose every row is the source's row cut at
/// the region, its chroma from the chroma sample the region begins on; the
/// whole region is the source; and the view owned and packed is the same.
#[test]
fn a_region_is_a_view_whose_rows_are_the_source_s() {
    let rgba = form(7, 5, Layout::Interleaved(Channels::Rgba), Sample::U16_WHOLE);
    let sizes = packed_sizes(&rgba);
    let source = Raster::new(rgba, split(&counted(7 * 8 * 5, 3), &sizes, 6)).expect("padded");
    let view = source
        .region(Region {
            x: 1,
            y: 2,
            width: 4,
            height: 3,
        })
        .expect("inside");
    assert_eq!((view.width(), view.height()), (4, 3));
    for y in 0..3 {
        assert_eq!(view.row(0, y), source.row(0, y + 2).map(|row| &row[8..40]));
    }
    assert!(view.row(0, 3).is_none());
    assert_eq!(source.region(Region::whole(7, 5)).expect("whole"), source);
    let yuva = form(8, 6, ycbcr(Subsampling::Chroma420, true), Sample::U8);
    let total = yuva.packed_length().expect("a small raster");
    let source = Raster::packed(yuva, counted(total, 11)).expect("4:2:0 and alpha");
    let view = source
        .region(Region {
            x: 2,
            y: 2,
            width: 5,
            height: 3,
        })
        .expect("on whole chroma samples");
    for plane in [0, 3] {
        for y in 0..3 {
            let expected = source.row(plane, y + 2).map(|row| &row[2..7]);
            assert_eq!(view.row(plane, y), expected, "plane {plane} row {y}");
        }
    }
    for plane in [1, 2] {
        for y in 0..2 {
            let expected = source.row(plane, y + 1).map(|row| &row[1..4]);
            assert_eq!(view.row(plane, y), expected, "plane {plane} row {y}");
        }
        assert!(view.row(plane, 2).is_none());
    }
    assert_eq!(view.packed_bytes().len(), 15 + 6 + 6 + 15);
    let owned = view.clone().into_owned();
    assert_eq!(owned, view);
    assert_eq!(owned.packed_bytes(), view.packed_bytes());
    // Taken apart, it is its form and its planes, as it holds them.
    let (form_of, planes) = view.clone().into_parts();
    assert_eq!((&form_of, &planes[..]), (view.form(), view.planes()));
    let packed = view.packed_owned();
    assert_eq!(packed.packed_bytes(), view.packed_bytes());
    assert_eq!(
        Raster::packed(view.form().clone(), view.packed_bytes()).as_ref(),
        Ok(&packed)
    );
    let dv = form(8, 2, ycbcr(Subsampling::Chroma411, false), Sample::U8);
    let source = Raster::packed(dv, counted(16 + 4 + 4, 5)).expect("4:1:1");
    let view = source
        .region(Region {
            x: 4,
            y: 1,
            width: 4,
            height: 1,
        })
        .expect("on a whole chroma sample");
    assert_eq!(view.row(1, 0), source.row(1, 1).map(|row| &row[1..2]));
    assert_eq!(view.row(0, 0), source.row(0, 1).map(|row| &row[4..8]));
}

/// Verifies: REQ-COLOUR-6. Technique: boundary. Oracle: specification: a
/// region past an edge, of no pixel, or whose corner overflows is refused
/// as that region; one that begins inside a chroma sample -- an odd column
/// of 4:2:0, 4:2:2 or of four of 4:1:1, an odd row of 4:2:0 or 4:4:0 -- is
/// refused, and one on a whole chroma sample taken.
#[test]
fn a_region_outside_of_no_pixel_or_inside_a_chroma_sample_is_refused() {
    let rgb = form(8, 6, Layout::Interleaved(Channels::Rgb), Sample::U8);
    let source = Raster::packed(rgb, counted(144, 0)).expect("RGB");
    let at = |x, y, width, height| Region {
        x,
        y,
        width,
        height,
    };
    for outside in [
        at(6, 0, 3, 1),
        at(0, 5, 1, 2),
        at(0, 0, 0, 1),
        at(0, 0, 1, 0),
        at(u32::MAX, 0, 2, 1),
        at(0, u32::MAX, 1, 2),
        at(8, 0, 1, 1),
    ] {
        assert!(refuses(&source, outside), "{outside:?}");
    }
    for inside in [at(0, 0, 8, 6), at(7, 5, 1, 1), at(1, 1, 3, 3)] {
        assert!(source.region(inside).is_ok(), "{inside:?}");
    }
    let cases = [
        (Subsampling::Chroma444, (1, 1), None),
        (Subsampling::Chroma422, (2, 1), Some((1, 0))),
        (Subsampling::Chroma420, (2, 2), Some((1, 0))),
        (Subsampling::Chroma411, (4, 1), Some((2, 0))),
        (Subsampling::Chroma440, (1, 2), Some((0, 1))),
    ];
    for (subsampling, (x, y), cut) in cases {
        let planar = form(8, 6, ycbcr(subsampling, false), Sample::U8);
        let total = planar.packed_length().expect("a small raster");
        let source = Raster::packed(planar, counted(total, 0)).expect("planes");
        assert!(source.region(at(x, y, 2, 2)).is_ok(), "{subsampling:?}");
        if let Some((x, y)) = cut {
            assert!(refuses(&source, at(x, y, 2, 2)), "{subsampling:?}");
        }
    }
    let quarter = form(8, 6, ycbcr(Subsampling::Chroma420, false), Sample::U8);
    let source = Raster::packed(quarter, counted(48 + 24, 0)).expect("4:2:0");
    assert!(refuses(&source, at(0, 1, 2, 2)));
}

/// Verifies: REQ-COLOUR-8. Technique: boundary. Oracle: specification
/// (the CIE 1931 diagram's bounding triangle): chromaticities on its edges
/// are taken; one below nought, one of no y, one past x + y = 1, and one
/// not a number or infinite, are refused with their coordinates.
#[test]
fn a_chromaticity_is_held_inside_the_diagram() {
    let white = Chromaticity::new(0.3127, 0.329).expect("D65");
    assert_eq!((white.x(), white.y()), (0.3127, 0.329));
    for (x, y) in [
        (0.0, 1.0),
        (0.5, 0.5),
        (0.25, 0.75),
        (0.0, f32::MIN_POSITIVE),
    ] {
        assert!(Chromaticity::new(x, y).is_ok(), "{x}, {y}");
    }
    for (x, y) in [
        (1.0, 0.0),
        (0.5, 0.0),
        (-0.01, 0.5),
        (0.6, 0.5),
        (0.3, -0.1),
        (f32::NAN, 0.3),
        (0.3, f32::NAN),
        (f32::INFINITY, 0.3),
        (0.3, f32::NEG_INFINITY),
    ] {
        let refusal = Chromaticity::new(x, y);
        assert!(
            matches!(
                refusal,
                Err(Refused::Chromaticity { x: said_x, y: said_y })
                    if said_x.to_bits() == x.to_bits() && said_y.to_bits() == y.to_bits()
            ),
            "{x}, {y}: {refusal:?}"
        );
    }
}

/// Verifies: REQ-COLOUR-8. Technique: boundary. Oracle: specification: a
/// sampled curve has 2 to 4,096 entries, each from nought to one; none, 1
/// and 4,097 entries, and an entry of 1.0001, below nought or not a
/// number, are refused with the curve's entries.
#[test]
fn a_curve_holds_2_to_4096_entries_from_nought_to_one() {
    assert_eq!(MOST_CURVE_ENTRIES, 4096);
    let ramp = |entries: u16| -> Vec<f32> {
        let last = f32::from(entries - 1);
        (0..entries).map(|at| f32::from(at) / last).collect()
    };
    for entries in [2, 3, 4096] {
        let curve = Curve::new(ramp(entries)).expect("a curve within the bounds");
        assert_eq!(curve.entries().len(), usize::from(entries));
        assert_eq!(curve.entries().last(), Some(&1.0));
    }
    assert_eq!(
        Curve::new(ramp(4097)).err(),
        Some(Refused::Curve { entries: 4097 })
    );
    assert_eq!(
        Curve::new(vec![0.5]).err(),
        Some(Refused::Curve { entries: 1 })
    );
    assert_eq!(
        Curve::new(Vec::new()).err(),
        Some(Refused::Curve { entries: 0 })
    );
    for entry in [1.0001, -0.1, f32::NAN, f32::INFINITY] {
        assert_eq!(
            Curve::new(vec![0.0, entry]).err(),
            Some(Refused::Curve { entries: 2 }),
            "{entry}"
        );
    }
}

/// Verifies: REQ-COLOUR-8. Technique: boundary. Oracle: specification: a
/// table of colours has 2 to 33 samples a side and as many finite colours
/// as its side cubed; sides 0, 1 and 34, a colour too few, and an infinite
/// or not-a-number colour are refused with the side and the colours.
#[test]
fn a_table_holds_2_to_33_samples_a_side_of_finite_colours() {
    assert_eq!(MOST_TABLE_SIDE, 33);
    let lattice = |side: u8| vec![[0.5_f32; 3]; usize::from(side).pow(3)];
    let two = Table::new(2, lattice(2)).expect("a side of two");
    assert_eq!((two.side(), two.colours().len()), (2, 8));
    let most = Table::new(33, lattice(33)).expect("a side of 33");
    assert_eq!(most.colours().len(), 35_937);
    for side in [0, 1, 34] {
        assert_eq!(
            Table::new(side, lattice(side)).err(),
            Some(Refused::Table {
                side,
                colours: usize::from(side).pow(3)
            })
        );
    }
    let mut short = lattice(2);
    short.pop();
    assert_eq!(
        Table::new(2, short).err(),
        Some(Refused::Table {
            side: 2,
            colours: 7
        })
    );
    for value in [f32::INFINITY, f32::NAN] {
        let mut colours = lattice(2);
        colours[3][1] = value;
        assert_eq!(
            Table::new(2, colours).err(),
            Some(Refused::Table {
                side: 2,
                colours: 8
            }),
            "{value}"
        );
    }
}

/// Verifies: REQ-COLOUR-8. Technique: partition. Oracle: specification: a
/// closed form of curves says its transfer -- a named one specified, or
/// one or three sampled curves -- and is refused as the transfer named
/// unspecified or of none, two or four curves; a table needs no transfer.
#[test]
fn a_closed_form_says_its_transfer() {
    let curves =
        |count: usize| Transfer::Sampled(vec![Curve::new(vec![0.0, 1.0]).expect("a curve"); count]);
    let cases = [
        (Transfer::Named(TransferCharacteristics::Unspecified), false),
        (Transfer::Named(TransferCharacteristics::Srgb), true),
        (Transfer::Named(TransferCharacteristics::Pq), true),
        (curves(0), false),
        (curves(1), true),
        (curves(2), false),
        (curves(3), true),
        (curves(4), false),
    ];
    for (at, (transfer, stated)) in cases.into_iter().enumerate() {
        let said = ClosedForm::Curves {
            primaries: bt709_chromaticities(),
            transfer,
        };
        // Made past `Colour::closed`, the form is held to the same when a
        // raster is.
        let raster = Raster::packed(
            Form {
                colour: Colour::Closed(Arc::new(said.clone())),
                ..form(1, 1, Layout::Interleaved(Channels::Rgb), Sample::U8)
            },
            vec![0; 3],
        );
        let closed = Colour::closed(said);
        assert_eq!(
            closed.err(),
            (!stated).then_some(Refused::Transfer),
            "case {at}"
        );
        assert_eq!(
            raster.err(),
            (!stated).then_some(Refused::Transfer),
            "case {at}"
        );
    }
    let lattice = vec![[0.5_f32; 3]; 8];
    let table = Colour::closed(ClosedForm::Table(
        Table::new(2, lattice).expect("a side of two"),
    ))
    .expect("a table needs no transfer");
    assert_eq!(table.code_points(), None);
}

/// Verifies: REQ-COLOUR-7, REQ-COLOUR-8. Technique: partition. Oracle:
/// specification: each refusal is said in words naming its reason and
/// its figures.
#[test]
fn each_refusal_is_said_in_words_naming_its_reason() {
    let said = [
        (
            Refused::Size {
                width: 65_536,
                height: 1,
            },
            "a raster of 65536 by 1 pixels is outside the bounds",
        ),
        (
            Refused::Significant { bits: 8 },
            "8 significant bits are no sixteen-bit sample's",
        ),
        (
            Refused::Colourants { count: 33 },
            "33 colourants are outside 1 to 32",
        ),
        (
            Refused::Alpha,
            "the layout's alpha and the raster's do not agree",
        ),
        (
            Refused::Colour,
            "the colour does not describe samples of the layout",
        ),
        (
            Refused::Planes {
                expected: 3,
                given: 2,
            },
            "2 planes given, and the layout has 3",
        ),
        (
            Refused::Stride {
                plane: 1,
                stride: 2,
                row: 3,
            },
            "plane 1's stride of 2 bytes does not hold a row of 3",
        ),
        (
            Refused::Region {
                x: 1,
                y: 0,
                width: 2,
                height: 2,
            },
            "a region of 2 by 2 at 1, 0 is outside or cuts its raster",
        ),
        (
            Refused::Chromaticity { x: 0.6, y: 0.5 },
            "the chromaticity 0.6, 0.5 is outside the diagram",
        ),
        (
            Refused::Curve { entries: 4097 },
            "a curve of 4097 entries is no transfer curve",
        ),
        (
            Refused::Table {
                side: 34,
                colours: 39_304,
            },
            "a table of side 34 with 39304 colours is no colour table",
        ),
        (
            Refused::Transfer,
            "a closed form's transfer is unspecified or of a wrong number of curves",
        ),
        (
            Refused::Frames { most: 10_000 },
            "an animation holds at most 10000 frames",
        ),
        (
            Refused::Budget {
                bytes: 48,
                budget: 36,
            },
            "48 bytes of frames are more than the budget of 36",
        ),
    ];
    for (refusal, words) in said {
        assert_eq!(refusal.to_string(), words);
    }
}

/// Verifies: REQ-COLOUR-7. Technique: partition. Oracle: specification: a
/// layout, a sample, an order of channels and a colour are each said in
/// words of their own, as a refusal names them.
#[test]
fn each_form_is_said_in_words() {
    assert_eq!(
        [
            Layout::Interleaved(Channels::Rgb),
            Layout::Interleaved(colourants(5)),
            ycbcr(Subsampling::Chroma420, true),
            ycbcr(Subsampling::Chroma411, false),
        ]
        .map(|layout| layout.to_string()),
        [
            "interleaved RGB",
            "interleaved 5 colourants",
            "planar Y'CbCr and alpha at 4:2:0",
            "planar Y'CbCr at 4:1:1",
        ]
    );
    assert_eq!(
        samples()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "8-bit integers",
            "16-bit integers of 9 significant bits",
            "16-bit integers of 10 significant bits",
            "16-bit integers of 16 significant bits",
            "16-bit floats",
            "32-bit floats",
        ]
    );
    assert_eq!(
        Channels::ORDERS.map(|channels| channels.to_string()),
        [
            "grey",
            "grey and alpha",
            "RGB",
            "BGR",
            "RGBA",
            "BGRA",
            "ARGB",
            "ABGR"
        ]
    );
    let five = Channels::Colourants(Colourants::new(5).expect("five"));
    assert_eq!(
        [Channels::Cmyk, five].map(|channels| channels.to_string()),
        ["CMYK", "5 colourants"]
    );
    // Grey, with its alpha or without, is the one colour of one channel.
    assert_eq!(
        Channels::ORDERS.map(Channels::grey),
        [true, true, false, false, false, false, false, false]
    );
    assert!(!Channels::Cmyk.grey() && !five.grey());
    let table = Colour::closed(ClosedForm::Table(
        Table::new(2, vec![[0.0; 3]; 8]).expect("a side of two"),
    ))
    .expect("a table");
    assert_eq!(
        [
            Colour::SRGB,
            Colour::CodePoints(BT709_LIMITED),
            srgb_closed(),
            table,
            Colour::Unstated,
        ]
        .map(|colour| colour.to_string()),
        [
            "the code points BT.709, sRGB, the identity and full range",
            "the code points BT.709, BT.709, BT.709 and limited range",
            "primaries and curves",
            "a table of colours",
            "the document's colour",
        ]
    );
}

/// Verifies: REQ-COLOUR-9. Technique: boundary. Oracle: specification
/// (10,000 frames the most): an animation takes its 10,000th frame and
/// refuses the 10,001st by the most, keeping the 10,000 before it, each
/// owned whatever it was borrowed from.
#[test]
fn an_animation_holds_its_10_000th_frame_and_refuses_the_next() {
    assert_eq!(MOST_FRAMES, 10_000);
    let pixel = grey_pixel();
    let mut animation = Animation::new(1, 1, u64::MAX).expect("a canvas of a pixel");
    for _ in 0..MOST_FRAMES {
        animation
            .push(Frame::new(pixel.clone(), Duration::ZERO, 0, 0))
            .expect("a frame within the most");
    }
    assert_eq!(animation.frames().len(), 10_000);
    assert_eq!(
        animation.push(Frame::new(pixel, Duration::ZERO, 0, 0)),
        Err(Refused::Frames { most: 10_000 })
    );
    assert_eq!(animation.frames().len(), 10_000);
    assert_eq!(animation.bytes(), 10_000);
    assert_eq!((animation.width(), animation.height()), (1, 1));
}

/// Verifies: REQ-COLOUR-9. Technique: boundary. Oracle: specification: an
/// animation takes frames whose bytes together reach its budget exactly,
/// refuses the frame past it naming the bytes and the budget, keeps the
/// frames before it as they were, and takes a smaller frame after.
#[test]
fn a_frame_past_the_budget_is_refused_and_the_frames_before_it_kept() {
    let rgb = form(2, 2, Layout::Interleaved(Channels::Rgb), Sample::U8);
    let square = Raster::packed(rgb, counted(12, 0)).expect("two by two");
    let corners = [(0, 0), (2, 0), (0, 2), (2, 2)];
    let mut exact = Animation::new(4, 4, 36).expect("a canvas");
    for (x, y) in &corners[..3] {
        exact
            .push(Frame::new(square.clone(), Duration::ZERO, *x, *y))
            .expect("within the budget");
    }
    assert_eq!(exact.bytes(), 36);
    assert_eq!(
        exact.push(Frame::new(square.clone(), Duration::ZERO, 2, 2)),
        Err(Refused::Budget {
            bytes: 48,
            budget: 36
        })
    );
    assert_eq!((exact.frames().len(), exact.bytes()), (3, 36));
    let mut tight = Animation::new(4, 4, 35).expect("a canvas");
    for (x, y) in &corners[..2] {
        tight
            .push(Frame::new(square.clone(), Duration::ZERO, *x, *y))
            .expect("within the budget");
    }
    assert_eq!(
        tight.push(Frame::new(square.clone(), Duration::ZERO, 0, 2)),
        Err(Refused::Budget {
            bytes: 36,
            budget: 35
        })
    );
    let kept: Vec<Region> = tight.frames().iter().map(Frame::region).collect();
    assert_eq!(
        kept,
        [
            Region {
                x: 0,
                y: 0,
                width: 2,
                height: 2
            },
            Region {
                x: 2,
                y: 0,
                width: 2,
                height: 2
            }
        ]
    );
    assert!(tight.frames().iter().all(|frame| *frame.raster() == square));
    assert!(
        tight
            .frames()
            .iter()
            .all(|frame| frame.shown() == Duration::ZERO)
    );
    tight
        .push(Frame::new(grey_pixel(), Duration::ZERO, 3, 3))
        .expect("a pixel within what is left");
    assert_eq!((tight.frames().len(), tight.bytes()), (3, 25));
}

/// Verifies: REQ-COLOUR-9. Technique: boundary. Oracle: specification: a
/// frame that reaches the canvas's edge is taken; one past it, one larger
/// than the canvas and one whose corner overflows are refused as their
/// region, the frames before them kept; a canvas outside a raster's bounds
/// is refused by its size.
#[test]
fn a_frame_off_the_canvas_is_refused() {
    let rgb = form(2, 2, Layout::Interleaved(Channels::Rgb), Sample::U8);
    let square = Raster::packed(rgb, counted(12, 0)).expect("two by two");
    let mut animation = Animation::new(4, 4, u64::MAX).expect("a canvas");
    animation
        .push(Frame::new(square.clone(), Duration::ZERO, 2, 2))
        .expect("at the edge");
    for (x, y) in [(3, 2), (2, 3), (4, 0), (u32::MAX, 0), (0, u32::MAX)] {
        assert_eq!(
            animation.push(Frame::new(square.clone(), Duration::ZERO, x, y)),
            Err(Refused::Region {
                x,
                y,
                width: 2,
                height: 2
            })
        );
    }
    let wide = form(5, 1, Layout::Interleaved(Channels::Grey), Sample::U8);
    let wide = Raster::packed(wide, vec![0_u8; 5]).expect("five by one");
    assert_eq!(
        animation.push(Frame::new(wide, Duration::ZERO, 0, 0)),
        Err(Refused::Region {
            x: 0,
            y: 0,
            width: 5,
            height: 1
        })
    );
    assert_eq!(animation.frames().len(), 1);
    for (width, height) in [(0, 4), (4, 0), (65_536, 1), (16_384, 16_385)] {
        assert_eq!(
            Animation::new(width, height, 0).err(),
            Some(Refused::Size { width, height })
        );
    }
    assert!(Animation::new(16_384, 16_384, 0).is_ok());
}

/// Whether every number from nought to 255 that `read` reads is one of
/// `defined` and reads as itself, and every other is reserved, naming
/// `kind` and the number.
fn holds_h_273_s_numbers(
    kind: &'static str,
    defined: &[u8],
    read: impl Fn(u8) -> Result<u8, Reserved>,
) {
    for code in 0..=u8::MAX {
        let expected = if defined.contains(&code) {
            Ok(code)
        } else {
            Err(Reserved { kind, code })
        };
        assert_eq!(read(code), expected, "{kind} {code}");
    }
}

/// Verifies: REQ-COLOUR-10. Technique: partition, boundary. Oracle:
/// specification (ITU-T H.273 tables 2, 3, 4 and 8, and clause 8.3's
/// `VideoFullRangeFlag`): every number from nought to 255 of each kind is
/// read -- the primaries 1, 2, 4 to 12 and 22, the transfer 1, 2 and 4 to
/// 18, the matrix 0, 1, 2 and 4 to 17, the location 0 to 5, the flag 0
/// and 1 -- as the code point that gives it back, and every other is
/// refused as reserved, naming its kind and number.
#[test]
fn every_number_h_273_defines_is_its_code_point_and_every_other_reserved() {
    let primaries = [1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 22];
    let transfer: Vec<u8> = (1..=18).filter(|&code| code != 3).collect();
    let matrix: Vec<u8> = (0..=17).filter(|&code| code != 3).collect();
    holds_h_273_s_numbers("colour primaries", &primaries, |code| {
        ColourPrimaries::from_code(code).map(ColourPrimaries::code)
    });
    holds_h_273_s_numbers("transfer characteristics", &transfer, |code| {
        TransferCharacteristics::from_code(code).map(TransferCharacteristics::code)
    });
    holds_h_273_s_numbers("matrix coefficients", &matrix, |code| {
        MatrixCoefficients::from_code(code).map(MatrixCoefficients::code)
    });
    holds_h_273_s_numbers("chroma sample location type", &[0, 1, 2, 3, 4, 5], |code| {
        ChromaLocation::from_code(code).map(ChromaLocation::code)
    });
    holds_h_273_s_numbers("video full range flag", &[0, 1], |code| {
        SampleRange::from_code(code).map(|range| u8::from(range.flag()))
    });
    assert_eq!(ColourPrimaries::ALL.map(ColourPrimaries::code), primaries);
    assert_eq!(
        TransferCharacteristics::ALL.map(TransferCharacteristics::code),
        transfer[..]
    );
    assert_eq!(
        MatrixCoefficients::ALL.map(MatrixCoefficients::code),
        matrix[..]
    );
    assert_eq!(
        ChromaLocation::ALL.map(ChromaLocation::code),
        [0, 1, 2, 3, 4, 5]
    );
    assert_eq!(
        ColourPrimaries::from_code(0)
            .expect_err("reserved")
            .to_string(),
        "colour primaries 0 is reserved: no code point of ITU-T H.273"
    );
    // Each code point has a word of its own, by which it is said.
    let primaries_words = ColourPrimaries::ALL.map(ColourPrimaries::word);
    let transfer_words = TransferCharacteristics::ALL.map(TransferCharacteristics::word);
    for words in [&primaries_words[..], &transfer_words[..]] {
        let mut distinct = words.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), words.len(), "{words:?}");
        assert!(words.iter().all(|word| !word.is_empty() && word.is_ascii()));
    }
    assert_eq!(ColourPrimaries::Smpte432.word(), "SMPTE EG 432");
    assert_eq!(TransferCharacteristics::Srgb.word(), "sRGB");
    // The matrices' words, in H.273's order of table 4.
    let matrix_words = [
        "the identity",
        "BT.709",
        "unspecified",
        "FCC",
        "BT.601 of 625 lines",
        "BT.601 of 525 lines",
        "SMPTE ST 240",
        "YCgCo",
        "BT.2020 non-constant luminance",
        "BT.2020 constant luminance",
        "SMPTE ST 2085",
        "chromaticity-derived non-constant luminance",
        "chromaticity-derived constant luminance",
        "ICtCp",
        "IPT-C2",
        "YCgCo-Re",
        "YCgCo-Ro",
    ];
    assert_eq!(
        MatrixCoefficients::ALL.map(MatrixCoefficients::word),
        matrix_words
    );
}

/// Verifies: REQ-COLOUR-5. Technique: partition, a class per chroma
/// sample location. Oracle: specification (H.273 clause 8.7, table 8: the
/// chroma sample's place in half luma samples across and down, 0 to 5:
/// left, centre, top left, top, bottom left, bottom).
#[test]
fn each_chroma_location_is_its_offset_in_half_luma_samples() {
    assert_eq!(
        ChromaLocation::ALL.map(ChromaLocation::offset_halves),
        [[0, 1], [1, 1], [0, 0], [1, 0], [0, 2], [1, 2]]
    );
}

/// Verifies: REQ-COLOUR-6. Technique: partition. Oracle: specification:
/// each order of channels names where its red, green and blue lie and
/// where its alpha does -- grey's one sample for all three -- and CMYK and
/// colourants name none.
#[test]
fn each_order_of_channels_names_its_colours_and_its_alpha() {
    let five = Channels::Colourants(Colourants::new(5).expect("five"));
    for (channels, colour, alpha) in [
        (Channels::Grey, Some([0; 3]), None),
        (Channels::GreyAlpha, Some([0; 3]), Some(1)),
        (Channels::Rgb, Some([0, 1, 2]), None),
        (Channels::Bgr, Some([2, 1, 0]), None),
        (Channels::Rgba, Some([0, 1, 2]), Some(3)),
        (Channels::Bgra, Some([2, 1, 0]), Some(3)),
        (Channels::Argb, Some([1, 2, 3]), Some(0)),
        (Channels::Abgr, Some([3, 2, 1]), Some(0)),
        (Channels::Cmyk, None, None),
        (five, None, None),
    ] {
        assert_eq!(channels.colour(), colour, "{channels}");
        assert_eq!(channels.alpha(), alpha, "{channels}");
    }
}

/// Verifies: REQ-COLOUR-10. Technique: partition. Oracle: specification
/// (PNG's `cICP` order, H.273 tables 2-4): the code points of sRGB, Display
/// P3 and BT.2020 with sRGB's transfer are their numbers, read back the
/// same; four numbers with reserved ones are refused as the first of them;
/// the range is its flag.
#[test]
fn code_points_are_their_numbers_in_cicp_s_order() {
    for (points, codes) in [
        (CodePoints::SRGB, [1, 13, 0, 1]),
        (CodePoints::DISPLAY_P3, [12, 13, 0, 1]),
        (CodePoints::BT2020_SRGB_TRANSFER, [9, 13, 0, 1]),
        (BT709_LIMITED, [1, 1, 1, 0]),
    ] {
        assert_eq!(points.codes(), codes);
        assert_eq!(CodePoints::from_codes(codes), Ok(points));
    }
    for (codes, kind, code) in [
        ([0, 0, 3, 2], "colour primaries", 0),
        ([1, 0, 3, 2], "transfer characteristics", 0),
        ([1, 1, 3, 2], "matrix coefficients", 3),
        ([1, 1, 1, 2], "video full range flag", 2),
    ] {
        assert_eq!(CodePoints::from_codes(codes), Err(Reserved { kind, code }));
    }
    assert_eq!(SampleRange::from_flag(true), SampleRange::Full);
    assert_eq!(SampleRange::from_flag(false), SampleRange::Limited);
    assert!(SampleRange::Full.flag() && !SampleRange::Limited.flag());
}
