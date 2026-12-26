// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/integration.rs` at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); its streams read through the colour space the
// header gives in place of the `image` crate's colour management, and
// the relations between them, are atomos's own.

//! The colour spaces a JP2 file names, read from the streams of
//! upstream's `image` integration tests. Upstream converts each to sRGB
//! with moxcms and compares with references made so; atomos hands the
//! samples and the colour space to the PDF side, which manages colour.
//! So each stream's header is checked for the colour space, its profile
//! and its alpha; samples that need no colour management against
//! upstream's references; and two streams coding the same picture
//! differently against each other.

mod common;

use atomos_error::said;
use atomos_jpeg2000::{ColourSpace, Settings};

use common::{Picture, assert_header, check, decode, reference};

/// Whether `profile` is an ICC profile of `space` (ICC.1 7.2.6: the data
/// colour space at byte 16, the signature `acsp` at 36).
fn is_profile(profile: &[u8], space: [u8; 4]) -> bool {
    profile.get(36..40) == Some(b"acsp") && profile.get(16..20) == Some(&space[..])
}

/// The full decode of the stream `name`.
fn full(name: &str) -> Picture {
    decode(name, &Settings::default()).unwrap_or_else(|error| panic!("{name}: {}", said(&error)))
}

/// Asserts that `left` and `right` have the same size and channels and
/// differ by at most `tolerance` in any sample.
fn assert_close(left: &Picture, right: &Picture, tolerance: u8) {
    assert_eq!(
        (left.width, left.height, left.channels),
        (right.width, right.height, right.channels)
    );
    let largest = left
        .samples
        .iter()
        .zip(&right.samples)
        .map(|(left, right)| left.abs_diff(*right))
        .max();
    assert!(largest <= Some(tolerance), "differ by {largest:?}");
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
#[test]
fn a_cmyk_file_is_cmyk() {
    assert_header(
        "integration_cmyk",
        |space| *space == ColourSpace::Cmyk,
        false,
    );
    assert_eq!(full("integration_cmyk").channels, 4);
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
#[test]
fn a_cmyk_file_with_alpha_is_cmyk_with_alpha() {
    assert_header(
        "integration_cmyk_alpha",
        |space| *space == ColourSpace::Cmyk,
        true,
    );
    assert_eq!(full("integration_cmyk_alpha").channels, 5);
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
/// (The file's own profile, an RGB one.)
#[test]
fn an_rgb_profile_is_handed_on_with_its_channels() {
    assert_header(
        "integration_icc_rgb",
        |space| matches!(space, ColourSpace::Icc { profile, channels: 3 } if is_profile(profile, *b"RGB ")),
        false,
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
#[test]
fn a_grey_profile_is_handed_on_with_its_channel() {
    assert_header(
        "integration_icc_gray",
        |space| matches!(space, ColourSpace::Icc { profile, channels: 1 } if is_profile(profile, *b"GRAY")),
        false,
    );
}

/// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: reference.
/// (Method 3 of T.800 I.5.3.3 is not JP2's: the colour specification is
/// ignored and the samples are upstream's.)
#[test]
fn a_profile_of_method_3_is_ignored() {
    assert_header(
        "integration_icc_method_3_ignored",
        |space| *space == ColourSpace::Rgb,
        false,
    );
    check(
        "integration_icc_method_3_ignored",
        &reference("integration_icc_method_3_ignored"),
    );
}

/// Verifies: REQ-PDF-19. Technique: metamorphic. Oracle: relation.
/// (A CMYK colour specification of method 3 ignored: the components'
/// count still says CMYK, the samples those of the CMYK file.)
#[test]
fn a_cmyk_specification_of_method_3_is_ignored() {
    assert_header(
        "integration_cmyk_method_3_ignored",
        |space| *space == ColourSpace::Cmyk,
        false,
    );
    assert_close(
        &full("integration_cmyk_method_3_ignored"),
        &full("integration_cmyk"),
        0,
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
/// (ROMM-RGB named by enumeration: upstream's CC0 profile of it.)
#[test]
fn romm_rgb_is_handed_on_with_its_profile() {
    let romm = include_bytes!("../data/profiles/ProPhoto-v2-micro.icc");
    assert_header(
        "integration_colr_romm_rgb",
        |space| {
            *space
                == ColourSpace::Icc {
                    profile: romm,
                    channels: 3,
                }
        },
        false,
    );
}

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: reference.
/// (A profile whose header names no colour space: taken for RGB, the
/// samples as they are.)
#[test]
fn a_profile_naming_no_space_is_taken_for_rgb() {
    assert_header(
        "integration_icc_invalid",
        |space| *space == ColourSpace::Rgb,
        false,
    );
    check("integration_icc_invalid", &reference("main_rgb"));
}

/// The CC0 profile of `CIELab` upstream carries.
const LAB: &[u8] = include_bytes!("../data/profiles/LAB.icc");

/// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
/// (`CIELab` named by enumeration, with and without alpha, of 8, 16 and
/// 31 bits: upstream's CC0 profile of it.)
#[test]
fn cielab_is_handed_on_with_its_profile() {
    for (name, alpha) in [
        ("integration_colr_cielab", false),
        ("integration_colr_cielab_alpha", true),
        ("integration_colr_cielab_16bit", false),
        ("integration_colr_cielab_31bit", false),
        ("integration_colr_cielab_signed", false),
    ] {
        assert_header(
            name,
            |space| {
                *space
                    == ColourSpace::Icc {
                        profile: LAB,
                        channels: 3,
                    }
            },
            alpha,
        );
        assert_eq!(full(name).channels, 3 + usize::from(alpha), "{name}");
    }
}

/// Verifies: REQ-PDF-19. Technique: metamorphic. Oracle: relation.
/// (Signed and unsigned components of the same picture are brought to
/// the profile's ranges alike: within upstream's tolerance of 3.)
#[test]
fn signed_cielab_decodes_as_unsigned_cielab() {
    assert_close(
        &full("integration_colr_cielab_signed"),
        &full("integration_colr_cielab"),
        3,
    );
}
