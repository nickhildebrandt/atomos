// SPDX-License-Identifier: Apache-2.0

//! The one reader of ICC profiles, held through its interface: the bound
//! of a profile's size at its edge, the spaces it takes and the one it
//! refuses, the code points it knows and those it does not, its
//! transforms and the samples they refuse -- and any bytes at all read
//! without a panic. The profiles are written by the engine itself, the
//! reference the crate wraps.

use atomos_colour::{Kind, MOST_PROFILE_BYTES, Profile, Transform, Unusable};
use atomos_raster::{Channels, ColourPrimaries, Colourants, TransferCharacteristics};
use proptest::collection::vec;
use proptest::prelude::{any, prop_assert, proptest};

/// The bytes of `profile`, as the engine writes them.
fn written(profile: &moxcms::ColorProfile) -> Vec<u8> {
    profile
        .encode()
        .expect("the engine writes its own profiles")
}

/// sRGB's profile as bytes.
fn srgb_bytes() -> Vec<u8> {
    written(&moxcms::ColorProfile::new_srgb())
}

/// The transform of `profile`'s colours into sRGB, its samples floats.
fn into_srgb(profile: &Profile, from: Channels) -> Transform<f32> {
    profile
        .transform_f32(from, &Profile::srgb(), Channels::Rgb)
        .expect("a transform into sRGB")
}

/// Verifies: the bound of a profile's size (decision 0247 §7). Technique:
/// boundary. Oracle: specification (the engine's own bound, a byte short of
/// ten MiB): a profile of the bound is the engine's to judge; one byte
/// more is refused as large before the engine reads a byte.
#[test]
fn a_profile_past_the_bound_is_refused_before_it_is_read() {
    let mut at = srgb_bytes();
    at.resize(MOST_PROFILE_BYTES, 0);
    let read = Profile::read(&at);
    assert!(
        !matches!(read, Err(Unusable::Large { .. })),
        "{read:?}: a profile of the bound is the engine's to judge"
    );
    let past = vec![0; MOST_PROFILE_BYTES + 1];
    let refused = Profile::read(&past);
    assert!(
        matches!(refused, Err(Unusable::Large { bytes }) if bytes == MOST_PROFILE_BYTES + 1),
        "{refused:?}"
    );
}

/// Verifies: a profile that does not read is no description (decision
/// 0247 §7, 0254 §3). Technique: partition. Oracle: specification: bytes
/// that are no profile are unread, the engine's reason under them.
#[test]
fn bytes_that_are_no_profile_are_unread() {
    let unread = Profile::read(b"no profile");
    let Err(Unusable::Unread(reason)) = unread else {
        panic!("{unread:?}");
    };
    assert!(
        std::error::Error::source(&reason).is_some(),
        "{reason}: the engine's reason is the cause beneath it"
    );
    assert!(matches!(Profile::read(&[]), Err(Unusable::Unread(_))));
}

/// Verifies: the spaces a profile is taken in (decision 0254 §3).
/// Technique: partition. Oracle: specification: grey, RGB and CMYK, one,
/// three and four channels, and none for a space of no colour of the three.
#[test]
fn a_profile_has_the_kind_of_its_space() {
    let srgb = Profile::read(&srgb_bytes()).expect("sRGB reads");
    assert_eq!(srgb.kind(), Some(Kind::Rgb));
    let grey = Profile::read(&written(&moxcms::ColorProfile::new_gray_with_gamma(2.2)))
        .expect("grey reads");
    assert_eq!(grey.kind(), Some(Kind::Grey));
    assert_eq!(Profile::srgb_grey().kind(), Some(Kind::Grey));
    let lab = Profile::read(&written(&moxcms::ColorProfile::new_lab())).expect("Lab reads");
    assert_eq!(lab.kind(), None);
    let mut press = moxcms::ColorProfile::new_srgb();
    press.color_space = moxcms::DataColorSpace::Cmyk;
    let press = Profile::read(&written(&press)).expect("a CMYK header reads");
    assert_eq!(press.kind(), Some(Kind::Cmyk));
    let channels = [Kind::Grey, Kind::Rgb, Kind::Cmyk].map(Kind::components);
    assert_eq!(channels, [1, 3, 4]);
    let layouts = [Kind::Grey, Kind::Rgb, Kind::Cmyk].map(|kind| kind.channels().count());
    assert_eq!(layouts, channels);
    assert_eq!(
        [Kind::Grey, Kind::Rgb, Kind::Cmyk].map(Kind::channels),
        [Channels::Grey, Channels::Rgb, Channels::Cmyk]
    );
    let every = [
        Channels::Grey,
        Channels::GreyAlpha,
        Channels::Rgb,
        Channels::Rgba,
        Channels::Cmyk,
    ];
    assert_eq!(every.map(Channels::count), [1, 2, 3, 4, 4]);
    assert_eq!(format!("{srgb:?}"), "Profile { kind: Some(Rgb), .. }");
    assert_eq!(format!("{lab:?}"), "Profile { kind: None, .. }");
}

/// Verifies: a transform that cannot be made is refused (decision 0254
/// §3). Technique: decision-table. Oracle: specification: a CMYK header
/// over RGB's tables reads, but no transform is made of it; channels in
/// an order the engine does not take -- BGR, ARGB, colourants -- are
/// refused by name, taken or given, at every sample type.
#[test]
fn a_profile_no_transform_is_made_of_is_refused() {
    let mut hollow = moxcms::ColorProfile::new_srgb();
    hollow.color_space = moxcms::DataColorSpace::Cmyk;
    let hollow = Profile::read(&written(&hollow)).expect("the header reads");
    let refused = hollow.transform_f32(Channels::Cmyk, &Profile::srgb(), Channels::Rgb);
    assert!(
        matches!(refused, Err(Unusable::Transform(_))),
        "{refused:?}"
    );
    let refused = hollow.transform_16bit(Channels::Cmyk, &Profile::srgb(), Channels::Rgb);
    assert!(
        matches!(refused, Err(Unusable::Transform(_))),
        "{refused:?}"
    );
    let refused = hollow.transform_8bit(Channels::Cmyk, &Profile::srgb(), Channels::Rgb);
    assert!(
        matches!(refused, Err(Unusable::Transform(_))),
        "{refused:?}"
    );
    let srgb = Profile::srgb();
    let five = Channels::Colourants(Colourants::new(5).expect("five colourants"));
    for other in [
        Channels::Bgr,
        Channels::Bgra,
        Channels::Argb,
        Channels::Abgr,
        five,
    ] {
        let named = |refused: Option<Unusable>| matches!(refused, Some(Unusable::Channels { channels }) if channels == other);
        assert!(named(
            srgb.transform_8bit(other, &srgb, Channels::Rgb).err()
        ));
        assert!(named(
            srgb.transform_16bit(Channels::Rgb, &srgb, other).err()
        ));
        assert!(named(
            srgb.transform_f32(other, &srgb, Channels::Rgba).err()
        ));
    }
    let refused = srgb
        .transform_8bit(Channels::Bgr, &srgb, Channels::Rgb)
        .expect_err("BGR");
    assert_eq!(refused.to_string(), "the engine takes no pixels of BGR");
}

/// Verifies: a PNG's code points describe its colours (decision 0247 §7).
/// Technique: partition. Oracle: specification (ITU-T H.273): known code
/// points give their profile; reserved, unspecified and unknown ones none.
#[test]
fn code_points_give_a_profile_only_where_they_are_known() {
    let srgb = Profile::coded(ColourPrimaries::Bt709, TransferCharacteristics::Srgb)
        .expect("BT.709 with sRGB's transfer");
    assert_eq!(srgb.kind(), Some(Kind::Rgb));
    assert!(
        Profile::coded(ColourPrimaries::Smpte432, TransferCharacteristics::Srgb).is_some(),
        "Display P3"
    );
    for (primaries, transfer) in [
        (ColourPrimaries::Unspecified, TransferCharacteristics::Srgb),
        (ColourPrimaries::Bt709, TransferCharacteristics::Unspecified),
        (
            ColourPrimaries::Unspecified,
            TransferCharacteristics::Unspecified,
        ),
    ] {
        assert!(
            Profile::coded(primaries, transfer).is_none(),
            "{primaries:?} and {transfer:?} are no known code points"
        );
    }
}

/// Verifies: a profile that is sRGB keeps its pixels (decision 0247 §7).
/// Technique: differential. Oracle: reference (the profile made in place
/// against the one read from its bytes): sRGB into sRGB keeps every colour
/// of a lattice within a step of eight bits in every sample type, the
/// wide spaces keep their own, and sRGB's grey of one channel is the same
/// grey in sRGB's three.
#[test]
fn srgb_into_srgb_keeps_its_colours() {
    let lattice: Vec<u8> = (0..=255_u8)
        .step_by(51)
        .flat_map(|level| [level, 255 - level, level / 2])
        .collect();
    let read = Profile::read(&srgb_bytes()).expect("sRGB reads");
    for profile in [Profile::srgb(), read] {
        let eight = profile
            .transform_8bit(Channels::Rgb, &Profile::srgb(), Channels::Rgb)
            .expect("8 bits");
        let mut out = vec![0; lattice.len()];
        eight.apply(&lattice, &mut out).expect("whole pixels");
        assert!(
            lattice.iter().zip(&out).all(|(a, b)| a.abs_diff(*b) <= 1),
            "{out:?}"
        );
        let sixteen = profile
            .transform_16bit(Channels::Rgb, &Profile::srgb(), Channels::Rgb)
            .expect("16 bits");
        let wide: Vec<u16> = lattice
            .iter()
            .map(|&sample| u16::from(sample) * 257)
            .collect();
        let mut out = vec![0; wide.len()];
        sixteen.apply(&wide, &mut out).expect("whole pixels");
        assert!(
            wide.iter().zip(&out).all(|(a, b)| a.abs_diff(*b) <= 257),
            "{out:?}"
        );
        let floats: Vec<f32> = lattice
            .iter()
            .map(|&sample| f32::from(sample) / 255.0)
            .collect();
        let mut out = vec![0.0; floats.len()];
        into_srgb(&profile, Channels::Rgb)
            .apply(&floats, &mut out)
            .expect("whole pixels");
        assert!(
            floats
                .iter()
                .zip(&out)
                .all(|(a, b)| (a - b).abs() <= 1.0 / 255.0),
            "{out:?}"
        );
    }
    for wide in [Profile::display_p3(), Profile::rec2020_srgb_transfer()] {
        let kept = wide
            .transform_8bit(Channels::Rgba, &wide, Channels::Rgba)
            .expect("a space into itself");
        let pixels = [10, 200, 30, 128];
        let mut out = [0; 4];
        kept.apply(&pixels, &mut out).expect("a pixel");
        assert!(
            pixels.iter().zip(&out).all(|(a, b)| a.abs_diff(*b) <= 1),
            "{out:?}"
        );
    }
    // sRGB's grey of one channel is that grey in sRGB, each of its three.
    let grey = Profile::srgb_grey()
        .transform_8bit(Channels::Grey, &Profile::srgb(), Channels::Rgb)
        .expect("grey into RGB");
    let levels = [0, 51, 128, 204, 255];
    let mut out = [0; 15];
    grey.apply(&levels, &mut out).expect("five pixels");
    assert!(
        levels
            .iter()
            .zip(out.as_chunks::<3>().0)
            .all(|(level, pixel)| pixel.iter().all(|sample| sample.abs_diff(*level) <= 1)),
        "{out:?}"
    );
}

/// Verifies: a profile written as ICC bytes is the profile (decision 0254
/// §6, the output intent of a PDF/A file). Technique: example, round trip.
/// Oracle: specification (ISO 15076-1 section 7.2, the profile header: its
/// size, version, class, space, connection space and signature at their
/// offsets) and the crate's own reader: sRGB's bytes read back as RGB and
/// keep every colour of a lattice within a step of eight bits into sRGB.
#[test]
fn srgb_written_as_icc_bytes_reads_back_as_srgb() {
    let bytes = Profile::srgb().encoded().expect("sRGB is written");
    let field = |at: usize| bytes.get(at..at + 4).expect("a header field");
    assert_eq!(
        field(0),
        u32::try_from(bytes.len()).expect("a size").to_be_bytes(),
        "the size is the profile's"
    );
    assert_eq!(field(8), [4, 0x30, 0, 0], "version 4.3.0");
    assert_eq!(field(12), b"mntr", "a display profile");
    assert_eq!(field(16), b"RGB ", "of RGB");
    assert_eq!(field(20), b"XYZ ", "on XYZ");
    assert_eq!(field(36), b"acsp", "the profile's signature");
    let read = Profile::read(&bytes).expect("the bytes read");
    assert_eq!(read.kind(), Some(Kind::Rgb));
    let lattice: Vec<u8> = (0..=255_u8)
        .step_by(51)
        .flat_map(|level| [level, 255 - level, level / 2])
        .collect();
    let mut out = vec![0; lattice.len()];
    read.transform_8bit(Channels::Rgb, &Profile::srgb(), Channels::Rgb)
        .expect("8 bits")
        .apply(&lattice, &mut out)
        .expect("whole pixels");
    assert!(
        lattice.iter().zip(&out).all(|(a, b)| a.abs_diff(*b) <= 1),
        "{out:?}"
    );
}

/// Verifies: the transform's refusal of samples (decision 0254 §3).
/// Technique: boundary, state-transition. Oracle: specification: a grey
/// pixel of sRGB's grey is that grey in sRGB, its alpha carried; samples
/// that are no whole pixels, or fewer pixels out than in, are refused, and
/// the transform transforms again after.
#[test]
fn samples_that_are_no_whole_pixels_are_refused() {
    let grey = Profile::srgb_grey()
        .transform_8bit(Channels::GreyAlpha, &Profile::srgb(), Channels::Rgba)
        .expect("grey into sRGB");
    assert_eq!(
        (grey.from(), grey.to()),
        (Channels::GreyAlpha, Channels::Rgba)
    );
    assert_eq!(
        format!("{grey:?}"),
        "Transform { from: GreyAlpha, to: Rgba, .. }"
    );
    let mut out = [0; 4];
    grey.apply(&[100, 7], &mut out).expect("one pixel");
    assert!(
        out[..3].iter().all(|sample| sample.abs_diff(100) <= 1),
        "{out:?}"
    );
    assert_eq!(out[3], 7, "alpha is carried");
    let mut short = [0; 4];
    assert!(matches!(
        grey.apply(&[100], &mut short),
        Err(Unusable::Samples(_))
    ));
    let mut few = [0; 4];
    assert!(matches!(
        grey.apply(&[1, 2, 3, 4], &mut few),
        Err(Unusable::Samples(_))
    ));
    let again = grey.clone();
    again.apply(&[100, 7], &mut out).expect("one pixel again");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: a profile's bytes are untrusted (decision 0247 §7).
    /// Technique: property. Oracle: invariant: any bytes are read or
    /// refused, and a profile read is transformed into sRGB or refused,
    /// never a panic; a refusal of the size is only past the bound.
    #[test]
    fn any_bytes_are_read_or_refused(bytes in vec(any::<u8>(), 0..512), header in any::<bool>()) {
        let mut bytes = bytes;
        if header {
            let srgb = srgb_bytes();
            let kept = bytes.len().min(srgb.len());
            bytes[..kept].copy_from_slice(&srgb[..kept]);
        }
        match Profile::read(&bytes) {
            Err(Unusable::Large { .. }) => prop_assert!(false, "{} bytes are within the bound", bytes.len()),
            Err(_) => {}
            Ok(profile) => {
                if let Some(kind) = profile.kind()
                    && let Ok(transform) = profile.transform_f32(kind.channels(), &Profile::srgb(), Channels::Rgb)
                {
                    let pixel = vec![0.5; kind.components()];
                    let mut out = [0.0; 3];
                    prop_assert!(transform.apply(&pixel, &mut out).is_ok());
                }
            }
        }
    }
}
