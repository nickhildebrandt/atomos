// SPDX-License-Identifier: Apache-2.0

//! The kinds the engine's reasons are said by, each reason of the engine's
//! its kind.

use moxcms::{CmsError, MalformedSize, RenderingIntent};

use super::Unreadable;

/// Verifies: REQ-COLOUR-12. Technique: partition -- every reason the engine
/// has but its unsupported primaries, whose name spells colour as the
/// engine does and may stand in lib.rs alone (ci/foreign-words.tsv), its
/// kind the unsupported transfer's beside it. Oracle: specification: a
/// curve or table too large is large; a code point, connection, channels
/// or intent the engine does not take unsupported; a division by nought
/// arithmetic; every other malformed.
#[test]
fn every_reason_of_the_engine_s_is_said_by_its_kind() {
    let size = MalformedSize {
        size: 1,
        expected: 2,
    };
    let kinds = [
        (CmsError::CurveLutIsTooLarge, Unreadable::Large),
        (CmsError::OutOfMemory(1), Unreadable::Large),
        (CmsError::UnsupportedTrc(1), Unreadable::Unsupported),
        (
            CmsError::UnsupportedProfileConnection,
            Unreadable::Unsupported,
        ),
        (
            CmsError::UnsupportedChannelConfiguration,
            Unreadable::Unsupported,
        ),
        (
            CmsError::UnsupportedLutRenderingIntent(RenderingIntent::Perceptual),
            Unreadable::Unsupported,
        ),
        (CmsError::InvalidRenderingIntent, Unreadable::Unsupported),
        (
            CmsError::InvalidInksCountForProfile,
            Unreadable::Unsupported,
        ),
        (
            CmsError::ParametricCurveZeroDivision,
            Unreadable::Arithmetic,
        ),
        (CmsError::DivisionByZero, Unreadable::Arithmetic),
        (CmsError::BuildTransferFunction, Unreadable::Arithmetic),
        (CmsError::LaneSizeMismatch, Unreadable::Malformed),
        (CmsError::LaneMultipleOfChannels, Unreadable::Malformed),
        (CmsError::InvalidLayout, Unreadable::Malformed),
        (CmsError::InvalidProfile, Unreadable::Malformed),
        (CmsError::InvalidTrcCurve, Unreadable::Malformed),
        (CmsError::InvalidCicp, Unreadable::Malformed),
        (CmsError::UnknownTag(1), Unreadable::Malformed),
        (CmsError::UnknownTagTypeDefinition(1), Unreadable::Malformed),
        (CmsError::InvalidAtoBLut, Unreadable::Malformed),
        (CmsError::OverflowingError, Unreadable::Malformed),
        (CmsError::LUTTablesInvalidKind, Unreadable::Malformed),
        (CmsError::MalformedClut(size), Unreadable::Malformed),
        (
            CmsError::MalformedCurveLutTable(size),
            Unreadable::Malformed,
        ),
        (
            CmsError::MalformedTrcCurve(String::new()),
            Unreadable::Malformed,
        ),
        (
            CmsError::IncorrectlyFormedLut(String::new()),
            Unreadable::Malformed,
        ),
    ];
    for (reason, kind) in kinds {
        assert_eq!(Unreadable::of(&reason), kind, "{reason:?}");
    }
    let said = [
        Unreadable::Malformed,
        Unreadable::Large,
        Unreadable::Unsupported,
        Unreadable::Arithmetic,
    ]
    .map(|kind| kind.to_string());
    assert_eq!(
        said,
        [
            "the ICC engine finds the profile malformed",
            "the ICC engine finds a curve or table of the profile larger than it takes",
            "the ICC engine does not take what the profile names",
            "the ICC engine finds a curve of the profile that divides by nought",
        ]
    );
}
