// SPDX-License-Identifier: Apache-2.0

//! The one reader of ICC profiles, held through its interface: the bound
//! of a profile's size at its edge, its tag table held to its bounds before
//! the engine reads it -- and what the engine builds of a profile it reads
//! held to the profile's bytes --, the spaces it takes and the one it
//! refuses, the code points it knows and those it does not, its
//! transforms and the samples they refuse -- and any bytes at all read
//! without a panic. The profiles are written by the engine itself, the
//! reference the crate wraps, or laid out here as ISO 15076-1 lays them.

use atomos_colour::table::{MOST_TAGS, Table, Tag, VALUES_PER_BYTE};
use atomos_colour::{
    Embedded, Kind, MOST_PROFILE_BYTES, Profile, Transform, Ungathered, Unreadable, Unusable,
};
use atomos_raster::{Channels, ColourPrimaries, Colourants, TransferCharacteristics};
use moxcms::{ColorProfile, LutStore, LutWarehouse, ProfileText, ToneReprCurve};
use proptest::collection::vec;
use proptest::prelude::{Strategy, any, prop_assert, prop_oneof, proptest};
use proptest::sample::select;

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

/// A profile of sRGB's header as the engine writes it -- a display profile
/// of RGB on XYZ --, the table of `entries`, each a signature, the offset of
/// its data and its size, and `data` after the table (ISO 15076-1, 7.2 and
/// 7.3), its size written in its header.
fn tabled(entries: &[([u8; 4], u32, u32)], data: &[u8]) -> Vec<u8> {
    let mut bytes = srgb_bytes()[..128].to_vec();
    bytes.extend(u32::try_from(entries.len()).expect("a count").to_be_bytes());
    for (signature, offset, size) in entries {
        bytes.extend(signature);
        bytes.extend(offset.to_be_bytes());
        bytes.extend(size.to_be_bytes());
    }
    bytes.extend(data);
    let size = u32::try_from(bytes.len()).expect("a profile's size");
    bytes[..4].copy_from_slice(&size.to_be_bytes());
    bytes
}

/// Where the data after a table of `entries` entries begins.
fn after_table(entries: usize) -> u32 {
    u32::try_from(132 + 12 * entries).expect("a table's end")
}

/// A `curv` of `entries` entries rising from nought to the most.
fn curv(entries: u32) -> Vec<u8> {
    let mut data = b"curv\0\0\0\0".to_vec();
    data.extend(entries.to_be_bytes());
    for entry in 0..entries {
        let value = u64::from(entry) * 0xffff / u64::from(entries.max(2) - 1);
        data.extend(u16::try_from(value).unwrap_or(u16::MAX).to_be_bytes());
    }
    data
}

/// An `mft1` of three channels in and three out (ISO 15076-1, 10.11): its
/// matrix the identity, its input and output tables the identity, and a
/// grid of `grid` points a side, every point nought.
fn mft1(grid: u8) -> Vec<u8> {
    let mut data = b"mft1\0\0\0\0".to_vec();
    data.extend([3, 3, grid, 0]);
    for row in 0..3 {
        for column in 0..3 {
            let one: i32 = if row == column { 0x1_0000 } else { 0 };
            data.extend(one.to_be_bytes());
        }
    }
    let identity: Vec<u8> = (0..=255).collect();
    for _ in 0..3 {
        data.extend(&identity);
    }
    data.resize(data.len() + usize::from(grid).pow(3) * 3, 0);
    for _ in 0..3 {
        data.extend(&identity);
    }
    data
}

/// The values the engine built of `profile`, as it read it: its curves'
/// entries or parameters, its tables' entries and points and their
/// curves, its plain texts' and descriptions' characters.
fn engine_built(profile: &ColorProfile) -> u64 {
    let curve = |curve: &ToneReprCurve| match curve {
        ToneReprCurve::Lut(entries) => entries.len() as u64,
        ToneReprCurve::Parametric(parameters) => parameters.len() as u64,
    };
    let store = |store: &LutStore| match store {
        LutStore::Store8(values) => values.len() as u64,
        LutStore::Store16(values) => values.len() as u64,
    };
    let table = |table: &LutWarehouse| match table {
        LutWarehouse::Lut(lut) => {
            store(&lut.input_table) + store(&lut.clut_table) + store(&lut.output_table)
        }
        LutWarehouse::Multidimensional(lut) => {
            lut.clut.as_ref().map_or(0, store)
                + [&lut.a_curves, &lut.b_curves, &lut.m_curves]
                    .into_iter()
                    .flatten()
                    .map(curve)
                    .sum::<u64>()
        }
    };
    let characters = |text: &str| text.chars().count() as u64;
    // A text of records is not counted here: its variant's name spells its
    // word as the engine does, which no list lets this file name; the
    // walk's count of records is held by the table's own tests.
    let text = |text: &ProfileText| {
        if let ProfileText::PlainString(text) = text {
            characters(text)
        } else if let ProfileText::Description(description) = text {
            characters(&description.ascii_string) + characters(&description.unicode_string)
        } else {
            0
        }
    };
    [
        &profile.red_trc,
        &profile.green_trc,
        &profile.blue_trc,
        &profile.gray_trc,
    ]
    .into_iter()
    .flatten()
    .map(curve)
    .sum::<u64>()
        + [
            &profile.lut_a_to_b_perceptual,
            &profile.lut_a_to_b_colorimetric,
            &profile.lut_a_to_b_saturation,
            &profile.lut_b_to_a_perceptual,
            &profile.lut_b_to_a_colorimetric,
            &profile.lut_b_to_a_saturation,
            &profile.gamut,
        ]
        .into_iter()
        .flatten()
        .map(table)
        .sum::<u64>()
        + [
            &profile.description,
            &profile.copyright,
            &profile.viewing_conditions_description,
            &profile.device_manufacturer,
            &profile.device_model,
            &profile.char_target,
        ]
        .into_iter()
        .flatten()
        .map(text)
        .sum::<u64>()
}

/// Verifies: REQ-COLOUR-12. Technique: example, boundary (codequality-r19-1's
/// profile). Oracle: specification: one `mft1` of five megabytes named by
/// 441,670 entries of `A2B0` -- ten MiB, inside the bound of a profile's
/// bytes, which the engine read once an entry, terabytes of copying -- is
/// refused at its count, byte 128, before the engine reads a byte of it.
/// Escape: ESC-129.
#[test]
fn a_table_naming_one_large_lut_for_every_entry_is_refused_at_its_count() {
    let lut = mft1(119);
    let entries = 441_670;
    let at = after_table(entries);
    let named = vec![(*b"A2B0", at, u32::try_from(lut.len()).expect("a size")); entries];
    let bytes = tabled(&named, &lut);
    assert!(bytes.len() <= MOST_PROFILE_BYTES, "{}", bytes.len());
    let refused = Profile::read(&bytes);
    let Err(Unusable::Table(table)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(table, Table::Count);
    assert_eq!(
        table.to_string(),
        format!(
            "the ICC profile's tag table, counted at byte 128, names more than the {MOST_TAGS} \
             tags a profile may"
        )
    );
    assert_eq!(
        Profile::bounded(&bytes).map_err(|refusal| refusal.to_string()),
        Err("the ICC profile's tag table is refused".to_owned())
    );
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification
/// (a tag table names each tag once, ISO 15076-1 7.3): a table that names
/// `A2B0` twice is refused at its second entry, naming the tag, where the
/// engine read the table twice; once, it reads. Escape: ESC-129.
#[test]
fn a_table_naming_a_signature_twice_is_refused_at_its_second_entry() {
    let lut = mft1(2);
    let size = u32::try_from(lut.len()).expect("a size");
    let once = tabled(&[(*b"A2B0", after_table(1), size)], &lut);
    assert!(Profile::read(&once).is_ok());
    let twice = tabled(
        &[
            (*b"A2B0", after_table(2), size),
            (*b"A2B0", after_table(2), size),
        ],
        &lut,
    );
    let refused = Profile::read(&twice);
    assert!(
        matches!(
            refused,
            Err(Unusable::Table(Table::Repeated {
                at: 144,
                tag: Tag::DeviceToPcsPerceptual
            }))
        ),
        "{refused:?}"
    );
}

/// Verifies: REQ-COLOUR-12. Technique: boundary. Oracle: specification: one
/// `mft1` shared by the three intents from the device and the three into
/// it -- the engine builds its values for each -- is read where the six
/// builds are within the values a profile's bytes may build, and refused
/// at the entry past them; the one that passed reads alone. Escape: ESC-129.
#[test]
fn one_table_shared_by_every_intent_is_read_within_the_values_and_refused_past_them() {
    let lut = mft1(33);
    let size = u32::try_from(lut.len()).expect("a size");
    let signatures = [*b"A2B0", *b"A2B1", *b"A2B2", *b"B2A0", *b"B2A1", *b"B2A2"];
    let shared = |count: usize| {
        let entries: Vec<_> = signatures[..count]
            .iter()
            .map(|&signature| (signature, after_table(count), size))
            .collect();
        tabled(&entries, &lut)
    };
    // A table's values are its bytes, less its header: four shares are
    // within four values a byte, the fifth past them.
    for count in 1..=4 {
        let read = Profile::read(&shared(count));
        assert!(read.is_ok(), "{count}: {read:?}");
        let engine = ColorProfile::new_from_slice(&shared(count)).expect("the engine reads it");
        let bound = VALUES_PER_BYTE * shared(count).len() as u64;
        assert!(engine_built(&engine) <= bound, "{count}");
    }
    let refused = Profile::read(&shared(5));
    assert!(
        matches!(
            refused,
            Err(Unusable::Table(Table::Values {
                at: 180,
                tag: Tag::PcsToDeviceColorimetric
            }))
        ),
        "{refused:?}"
    );
}

/// Verifies: REQ-COLOUR-12. Technique: boundary. Oracle: specification:
/// a tag whose data end past the profile's bytes is refused at its entry,
/// naming it; one whose data end at the last byte reads.
#[test]
fn a_tag_whose_data_pass_the_profile_s_end_is_refused_at_its_entry() {
    let lut = mft1(2);
    let size = u32::try_from(lut.len()).expect("a size");
    assert!(Profile::read(&tabled(&[(*b"B2A0", after_table(1), size)], &lut)).is_ok());
    let refused = Profile::read(&tabled(&[(*b"B2A0", after_table(1), size + 1)], &lut));
    assert!(
        matches!(
            refused,
            Err(Unusable::Table(Table::Outside {
                at: 132,
                tag: Tag::PcsToDevicePerceptual
            }))
        ),
        "{refused:?}"
    );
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
/// 0247 §7, 0254 §3), said by the kind of the engine's reason
/// (REQ-COLOUR-12). Technique: partition. Oracle: specification: bytes that
/// are no profile are unread as malformed, a curve longer than the engine
/// takes as large, a function dividing by nought as such -- each the kind
/// alone beneath the refusal, never the engine's words.
#[test]
fn bytes_that_are_no_profile_are_unread_by_the_kind_of_the_engine_s_reason() {
    let unread = Profile::read(b"no profile");
    let Err(Unusable::Unread(reason)) = unread else {
        panic!("{unread:?}");
    };
    assert_eq!(reason, Unreadable::Malformed);
    assert!(matches!(
        Profile::read(&[]),
        Err(Unusable::Unread(Unreadable::Malformed))
    ));
    // A `curv` of 40,001 entries, one past the engine's bound, its entries
    // there.
    let long = tabled(&[(*b"rTRC", 144, 12 + 2 * 40_001)], &curv(40_001));
    let refused = Profile::read(&long);
    assert!(
        matches!(refused, Err(Unusable::Unread(Unreadable::Large))),
        "{refused:?}"
    );
    // A function of type 1, `Y = (aX + b)^g`, whose `a` is nought.
    let mut dividing = b"para\0\0\0\0\0\x01\0\0".to_vec();
    dividing.extend([0; 12]);
    let refused = Profile::read(&tabled(&[(*b"gTRC", 144, 24)], &dividing));
    assert!(
        matches!(refused, Err(Unusable::Unread(Unreadable::Arithmetic))),
        "{refused:?}"
    );
    let said = std::error::Error::source(&refused.expect_err("refused")).map(ToString::to_string);
    assert_eq!(
        said.as_deref(),
        Some("the ICC engine finds a curve of the profile that divides by nought")
    );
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

/// An `mAB ` of `inputs` channels in and three out (ISO 15076-1, 10.12):
/// its B curves and its A curves each `para` of a gamma of one, its grid
/// of two points a side of up to sixteen channels -- more than the
/// standard's fifteen, as the engine reads them -- every point nought.
fn mab(inputs: u8) -> Vec<u8> {
    let gamma = || {
        let mut curve = b"para\0\0\0\0\0\0\0\0".to_vec();
        curve.extend(0x1_0000_u32.to_be_bytes());
        curve
    };
    let curves_at = 32_u32;
    let grid_at = curves_at + 3 * 16;
    let a_at = (grid_at + 20 + 3 * (1 << inputs.min(16))).next_multiple_of(4);
    let mut data = b"mAB \0\0\0\0".to_vec();
    data.extend([inputs, 3, 0, 0]);
    for offset in [curves_at, 0, 0, grid_at, a_at] {
        data.extend(offset.to_be_bytes());
    }
    for _ in 0..3 {
        data.extend(gamma());
    }
    data.extend([2; 16]);
    data.extend([1, 0, 0, 0]);
    data.resize(a_at as usize, 0);
    for _ in 0..inputs {
        data.extend(gamma());
    }
    data
}

/// One tag's data of a kind the engine reads, as a property draws it: a
/// `curv`, an `mft1`, an `mAB ` of up to twenty channels in, an `mluc` of
/// records sharing one string, or bytes of no type.
fn any_data() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        (0_u32..3000).prop_map(curv),
        (2_u8..12).prop_map(mft1),
        (1_u8..=20).prop_map(mab),
        (1_u32..200, 0_u32..400).prop_map(|(records, units)| {
            let mut data = b"mluc\0\0\0\0".to_vec();
            data.extend(records.to_be_bytes());
            data.extend(12_u32.to_be_bytes());
            let string = 16 + 12 * records;
            for _ in 0..records {
                data.extend(b"enUS");
                data.extend((2 * units).to_be_bytes());
                data.extend(string.to_be_bytes());
            }
            data.resize(data.len() + 2 * units as usize, b'a');
            data
        }),
        vec(any::<u8>(), 0..64),
    ]
}

/// A tag table as a property draws it: up to sixteen entries, each a
/// signature of a kind the engine reads or an unknown one -- the same one
/// now and then -- naming one of the data drawn, with its size or none,
/// or an offset and size of its own.
fn any_tabled() -> impl Strategy<Value = Vec<u8>> {
    let signatures = [
        *b"rTRC", *b"gTRC", *b"bTRC", *b"kTRC", *b"A2B0", *b"A2B1", *b"A2B2", *b"B2A0", *b"B2A1",
        *b"B2A2", *b"gamt", *b"desc", *b"cprt", *b"dmnd", *b"wtpt", *b"zzzz",
    ];
    (
        vec(any_data(), 1..4),
        vec(
            (
                select(signatures.to_vec()),
                prop_oneof![
                    (0_usize..4, any::<bool>()).prop_map(Ok),
                    (any::<u32>(), any::<u32>()).prop_map(Err)
                ],
            ),
            0..16,
        ),
    )
        .prop_map(|(data, entries)| {
            let start = after_table(entries.len());
            let mut places = Vec::new();
            let mut at = start;
            for piece in &data {
                let size = u32::try_from(piece.len()).expect("a small piece");
                places.push((at, size));
                at += size.next_multiple_of(4);
            }
            let laid: Vec<_> = entries
                .into_iter()
                .map(|(signature, place)| match place {
                    Ok((index, sized)) => {
                        let (offset, size) = places[index % places.len()];
                        (signature, offset, if sized { size } else { 0 })
                    }
                    Err((offset, size)) => (signature, offset, size),
                })
                .collect();
            let mut bytes = Vec::new();
            for piece in &data {
                bytes.extend(piece);
                bytes.resize(bytes.len().next_multiple_of(4), 0);
            }
            tabled(&laid, &bytes)
        })
}

/// Verifies: REQ-COLOUR-13. Technique: boundary. Oracle: specification:
/// a profile a container carries is gathered from its stream or joined
/// from its pieces to exactly [`MOST_PROFILE_BYTES`], the two the same
/// bytes, and refused a byte past them; what it says of itself is its
/// length alone, never a byte of it.
#[test]
fn an_embedded_profile_is_gathered_and_joined_to_the_bound_and_says_its_length_alone() {
    let pieces: [&[u8]; 2] = [b"ab", b"c"];
    let joined = Embedded::joined(&pieces).expect("within the bound");
    assert_eq!(joined.bytes(), b"abc");
    assert_eq!(format!("{joined:?}"), "Embedded { bytes: 3 }");
    let gathered = Embedded::gathered(&b"abc"[..]).expect("within the bound");
    assert_eq!(gathered, joined);
    let whole = vec![0; MOST_PROFILE_BYTES];
    assert_eq!(
        Embedded::gathered(whole.as_slice())
            .expect("at the bound")
            .bytes()
            .len(),
        MOST_PROFILE_BYTES
    );
    let past = vec![0; MOST_PROFILE_BYTES + 1];
    assert!(matches!(
        Embedded::gathered(past.as_slice()),
        Err(Ungathered::Past)
    ));
    assert!(matches!(
        Embedded::joined(&[whole.as_slice(), b"x"]),
        Err(Ungathered::Past)
    ));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-COLOUR-12. Technique: property (§5d rule 45: the work
    /// counted, never timed). Oracle: the engine's own result: of every
    /// profile the reader takes, what the engine built -- its curves'
    /// entries, its tables' points, its texts' characters -- is at most
    /// [`VALUES_PER_BYTE`] values a byte of the profile, however its table
    /// names its tags' data.
    #[test]
    fn what_the_engine_builds_of_a_profile_read_is_held_to_its_bytes(bytes in any_tabled()) {
        if Profile::read(&bytes).is_ok() {
            let built = ColorProfile::new_from_slice(&bytes).map_or(0, |engine| engine_built(&engine));
            prop_assert!(
                built <= VALUES_PER_BYTE * bytes.len() as u64,
                "{built} values of {} bytes", bytes.len()
            );
        }
    }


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
