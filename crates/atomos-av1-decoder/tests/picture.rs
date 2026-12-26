// SPDX-License-Identifier: Apache-2.0

//! A decoded picture in `GStreamer`'s words, and its planes copied: each
//! mapping held to AV1's code points (ITU-T H.273) and `GStreamer`'s
//! names for them, row by row.

use atomos_av1_decoder::picture::{
    Coded, FRAME_SIZE_LIMIT, Rows, chroma_site, colorimetry, copy, fill, format, latency, matrix,
    neutral, plane, primaries, range, rgb, transfer,
};
use dav1d::PixelLayout;
use dav1d::pixel::{ChromaLocation, ColorPrimaries, MatrixCoefficients};
use dav1d::pixel::{TransferCharacteristic, YUVRange};
use gstreamer as gst;
use gstreamer_video as video;
use proptest::prelude::*;

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn every_layout_and_depth_has_its_format_and_monochrome_is_4_2_0() {
    use video::VideoFormat as F;
    let table = [
        (8, [F::I420, F::I420, F::Y42b, F::Y444, F::Gbr]),
        (
            10,
            [
                F::I42010le,
                F::I42010le,
                F::I42210le,
                F::Y44410le,
                F::Gbr10le,
            ],
        ),
        (
            12,
            [
                F::I42012le,
                F::I42012le,
                F::I42212le,
                F::Y44412le,
                F::Gbr12le,
            ],
        ),
    ];
    for (bits, [monochrome, i420, i422, i444, gbr]) in table {
        assert_eq!(format(PixelLayout::I400, bits, false), Some(monochrome));
        assert_eq!(format(PixelLayout::I420, bits, false), Some(i420));
        assert_eq!(format(PixelLayout::I422, bits, false), Some(i422));
        assert_eq!(format(PixelLayout::I444, bits, false), Some(i444));
        assert_eq!(format(PixelLayout::I444, bits, true), Some(gbr));
        // RGB is 4:4:4 alone in AV1.
        for layout in [PixelLayout::I400, PixelLayout::I420, PixelLayout::I422] {
            assert_eq!(format(layout, bits, true), None);
        }
    }
    assert_eq!(format(PixelLayout::I420, 16, false), None);
    assert_eq!(format(PixelLayout::I420, 0, false), None);
}

/// Verifies: R22.18. Technique: boundary. Oracle: specification.
#[test]
fn neutral_chroma_is_half_the_range() {
    assert_eq!(neutral(8), 128);
    assert_eq!(neutral(10), 512);
    assert_eq!(neutral(12), 2048);
    assert_eq!(neutral(0), 1);
    assert_eq!(neutral(99), 32768);
}

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn every_code_point_has_gstreamer_s_word_or_none() {
    use video::{VideoColorMatrix as M, VideoColorPrimaries as P, VideoTransferFunction as T};
    assert_eq!(
        range(YUVRange::Limited),
        video::VideoColorRange::Range16_235
    );
    assert_eq!(range(YUVRange::Full), video::VideoColorRange::Range0_255);
    let matrices = [
        (MatrixCoefficients::Identity, M::Rgb),
        (MatrixCoefficients::BT709, M::Bt709),
        (MatrixCoefficients::Unspecified, M::Bt709),
        (MatrixCoefficients::BT470M, M::Fcc),
        (MatrixCoefficients::BT470BG, M::Bt601),
        (MatrixCoefficients::ST240M, M::Smpte240m),
        (MatrixCoefficients::BT2020NonConstantLuminance, M::Bt2020),
        (MatrixCoefficients::Reserved, M::Unknown),
    ];
    for (coded, word) in matrices {
        assert_eq!(matrix(coded), word, "{coded:?}");
    }
    let transfers = [
        (TransferCharacteristic::BT1886, T::Bt709),
        (TransferCharacteristic::Unspecified, T::Bt709),
        (TransferCharacteristic::BT470M, T::Bt709),
        (TransferCharacteristic::BT470BG, T::Gamma28),
        (TransferCharacteristic::ST170M, T::Bt601),
        (TransferCharacteristic::ST240M, T::Smpte240m),
        (TransferCharacteristic::Linear, T::Gamma10),
        (TransferCharacteristic::Logarithmic100, T::Log100),
        (TransferCharacteristic::Logarithmic316, T::Log316),
        (TransferCharacteristic::SRGB, T::Srgb),
        (TransferCharacteristic::BT2020Ten, T::Bt202010),
        (TransferCharacteristic::BT2020Twelve, T::Bt202012),
        (TransferCharacteristic::PerceptualQuantizer, T::Smpte2084),
        (TransferCharacteristic::HybridLogGamma, T::AribStdB67),
        (TransferCharacteristic::Reserved, T::Unknown),
    ];
    for (coded, word) in transfers {
        assert_eq!(transfer(coded), word, "{coded:?}");
    }
    let primary_sets = [
        (ColorPrimaries::BT709, P::Bt709),
        (ColorPrimaries::Unspecified, P::Bt709),
        (ColorPrimaries::BT470M, P::Bt470m),
        (ColorPrimaries::BT470BG, P::Bt470bg),
        (ColorPrimaries::ST240M, P::Smpte240m),
        (ColorPrimaries::Film, P::Film),
        (ColorPrimaries::BT2020, P::Bt2020),
        (ColorPrimaries::ST428, P::Smptest428),
        (ColorPrimaries::P3DCI, P::Smpterp431),
        (ColorPrimaries::P3Display, P::Smpteeg432),
        (ColorPrimaries::Tech3213, P::Ebu3213),
        (ColorPrimaries::Reserved, P::Unknown),
    ];
    for (coded, word) in primary_sets {
        assert_eq!(primaries(coded), word, "{coded:?}");
    }
}

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn an_unspecified_colour_is_handed_on_as_bt_709_and_an_unspecified_site_as_the_caps_say() {
    // The dav1d crate reads every code point AV1 reserves -- `pri` 0, 3,
    // 13 to 21 and 23 and up, `trc` 0, 3 and 19 and up, `mtrx` 3 and 15
    // and up, `chr` 3 -- as unspecified (its `map_*` functions since
    // 0.12; 0.11.1 had no arm for 15 of them, pri 0, 3 and 13 to 21, trc
    // 0 and 3, mtrx 3 and chr 3, and panicked on each; the fed tests hold
    // those). ITU-T H.273's unspecified is BT.709 in GStreamer's words,
    // and an unspecified site is the caps'.
    use video::VideoTransferFunction as T;
    use video::{VideoColorMatrix as M, VideoColorPrimaries as P, VideoColorRange as R};
    let reserved = Coded {
        range: YUVRange::Limited,
        matrix: MatrixCoefficients::Unspecified,
        transfer: TransferCharacteristic::Unspecified,
        primaries: ColorPrimaries::Unspecified,
        location: ChromaLocation::Unspecified,
    };
    assert_eq!(
        colorimetry(&reserved, None),
        video::VideoColorimetry::new(R::Range16_235, M::Bt709, T::Bt709, P::Bt709)
    );
    assert!(!rgb(reserved.matrix, M::Unknown));
    for layout in [PixelLayout::I420, PixelLayout::I422] {
        assert_eq!(
            chroma_site(
                layout,
                reserved.location,
                None,
                video::VideoChromaSite::NONE
            ),
            video::VideoChromaSite::NONE
        );
    }
}

/// Verifies: R22.18. Technique: boundary. Oracle: specification.
#[test]
fn the_largest_picture_is_av1_s_largest_level_s_and_every_8k_film_fits() {
    // AV1's annex A.3: levels 6.0 to 6.3 allow 35,651,584 samples, the
    // largest any level defines; 8K UHD and 8192 by 4352 fit, a picture
    // of 16,384 by 16,384 -- level 6's largest width, past its largest
    // height of 8704 -- does not.
    let pictures = [
        ((8192_u64, 4352_u64), true),
        ((7680, 4320), true),
        ((16_384, 2176), true),
        ((8192, 4353), false),
        ((16_384, 16_384), false),
    ];
    for ((width, height), fits) in pictures {
        let samples: u64 = width * height;
        assert_eq!(
            samples <= u64::from(FRAME_SIZE_LIMIT),
            fits,
            "{width} by {height}"
        );
    }
}

/// A stream's sequence header of BT.709, limited range.
const BT709: Coded = Coded {
    range: YUVRange::Limited,
    matrix: MatrixCoefficients::BT709,
    transfer: TransferCharacteristic::BT1886,
    primaries: ColorPrimaries::BT709,
    location: ChromaLocation::Left,
};

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn the_caps_colorimetry_is_taken_where_it_is_known_and_the_header_s_elsewhere() {
    use video::VideoTransferFunction as T;
    use video::{VideoColorMatrix as M, VideoColorPrimaries as P, VideoColorRange as R};
    let coded = video::VideoColorimetry::new(R::Range16_235, M::Bt709, T::Bt709, P::Bt709);
    assert_eq!(colorimetry(&BT709, None), coded);
    let unknown = video::VideoColorimetry::new(R::Unknown, M::Unknown, T::Unknown, P::Unknown);
    assert_eq!(colorimetry(&BT709, Some(&unknown)), coded);
    let given = video::VideoColorimetry::new(R::Range0_255, M::Bt2020, T::Smpte2084, P::Bt2020);
    assert_eq!(colorimetry(&BT709, Some(&given)), given);
}

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn a_picture_is_rgb_where_the_caps_say_so_or_leave_it_to_an_identity_matrix() {
    use video::VideoColorMatrix as M;
    assert!(rgb(MatrixCoefficients::BT709, M::Rgb));
    assert!(rgb(MatrixCoefficients::Identity, M::Unknown));
    assert!(!rgb(MatrixCoefficients::Identity, M::Bt709));
    assert!(!rgb(MatrixCoefficients::BT709, M::Unknown));
}

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn the_chroma_site_is_the_caps_else_the_header_s_for_subsampled_layouts() {
    use video::VideoChromaSite as S;
    let default = S::NONE;
    for layout in [PixelLayout::I420, PixelLayout::I422] {
        assert_eq!(
            chroma_site(layout, ChromaLocation::Center, None, default),
            S::JPEG
        );
        assert_eq!(
            chroma_site(layout, ChromaLocation::Left, None, default),
            S::MPEG2
        );
        assert_eq!(
            chroma_site(layout, ChromaLocation::TopLeft, None, default),
            default
        );
        assert_eq!(
            chroma_site(layout, ChromaLocation::Left, Some(S::DV), default),
            S::DV
        );
    }
    for layout in [PixelLayout::I400, PixelLayout::I444] {
        assert_eq!(
            chroma_site(layout, ChromaLocation::Left, None, S::JPEG),
            S::JPEG
        );
    }
}

/// Verifies: R22.18. Technique: boundary. Oracle: specification.
#[test]
fn a_plane_s_size_is_its_layout_s_subsampling_rounded_up() {
    for index in 0..3 {
        assert_eq!(plane(PixelLayout::I444, 5, 3, index), (5, 3));
    }
    assert_eq!(plane(PixelLayout::I420, 5, 3, 0), (5, 3));
    assert_eq!(plane(PixelLayout::I420, 5, 3, 1), (3, 2));
    assert_eq!(plane(PixelLayout::I420, 5, 3, 2), (3, 2));
    assert_eq!(plane(PixelLayout::I422, 5, 3, 1), (3, 3));
    assert_eq!(plane(PixelLayout::I400, 4, 4, 2), (2, 2));
}

/// Verifies: R22.18. Technique: example. Oracle: specification.
#[test]
fn a_plane_is_copied_row_by_row_within_both_strides() {
    let source: Vec<u8> = (0..12).collect();
    let mut target = vec![0xff_u8; 10];
    copy(
        &Rows {
            bytes: &source[..],
            stride: 4,
        },
        &mut Rows {
            bytes: &mut target[..],
            stride: 5,
        },
        3,
        2,
    );
    assert_eq!(target, [0, 1, 2, 0xff, 0xff, 4, 5, 6, 0xff, 0xff]);
    // A row longer than either holds is cut at the shorter.
    let mut short = vec![0_u8; 2];
    copy(
        &Rows {
            bytes: &source[..],
            stride: 0,
        },
        &mut Rows {
            bytes: &mut short[..],
            stride: 2,
        },
        9,
        1,
    );
    assert_eq!(short, [0, 0]);
}

/// Verifies: R22.18. Technique: example. Oracle: specification.
#[test]
fn neutral_chroma_fills_each_row_in_its_sample_width() {
    let mut narrow = vec![0_u8; 6];
    fill(
        &mut Rows {
            bytes: &mut narrow[..],
            stride: 3,
        },
        2,
        2,
        128,
        false,
    );
    assert_eq!(narrow, [128, 128, 0, 128, 128, 0]);
    let mut wide = vec![0_u8; 8];
    fill(
        &mut Rows {
            bytes: &mut wide[..],
            stride: 4,
        },
        4,
        1,
        512,
        true,
    );
    assert_eq!(wide, [0, 2, 0, 2, 0, 0, 0, 0]);
}

/// Verifies: R22.18. Technique: example. Oracle: specification.
#[test]
fn the_latency_is_the_frames_held_back_at_the_stream_s_rate_or_30() {
    assert_eq!(
        latency(3, gst::Fraction::new(60, 1)),
        gst::ClockTime::from_mseconds(50)
    );
    assert_eq!(
        latency(3, gst::Fraction::new(0, 1)),
        gst::ClockTime::from_mseconds(100)
    );
    assert_eq!(
        latency(1, gst::Fraction::new(30_000, 1001)),
        gst::ClockTime::from_nseconds(33_366_666)
    );
}

proptest! {
    /// Verifies: R22.18. Technique: property. Oracle: invariant.
    #[test]
    fn a_copy_never_writes_past_its_rows_nor_reads_past_the_source(
        source in prop::collection::vec(any::<u8>(), 0..64),
        source_stride in 0..12_usize,
        target_length in 0..64_usize,
        target_stride in 1..12_usize,
        length in 0..16_usize,
        rows in 0..8_usize,
    ) {
        let mut target = vec![0xa5_u8; target_length];
        copy(
            &Rows { bytes: &source[..], stride: source_stride },
            &mut Rows { bytes: &mut target[..], stride: target_stride },
            length,
            rows,
        );
        for (at, byte) in target.iter().enumerate() {
            let (row, column) = (at / target_stride, at % target_stride);
            let copied = row < rows && column < length;
            let from = row * source_stride.max(1) + column;
            let expected = if copied && column < source_stride.max(1) && from < source.len() {
                source[from]
            } else {
                0xa5
            };
            prop_assert_eq!(*byte, expected, "byte {}", at);
        }
    }
}
