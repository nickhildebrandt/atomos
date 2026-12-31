// SPDX-License-Identifier: GPL-3.0-or-later

//! The names of the files a capture writes: upstream's time stamp, its
//! messages translated or not, a translation that cannot name a file, and
//! the further attempts where a name is taken.

use atomos_camera_model::naming::{Kind, Moment, file_name, stamp};
use atomos_camera_model::text::{PHOTO_FROM, RECORDING_FROM};
use atomos_gettext::Pseudolocale;
use proptest::prelude::*;

/// Upstream's example moment (`src/utils.rs:21-22`): 2023-05-21 11:05:59.
const MOMENT: Moment = Moment {
    year: 2023,
    month: 5,
    day: 21,
    hour: 11,
    minute: 5,
    second: 59,
    microsecond: 12_345,
};

#[test]
fn a_stamp_is_upstream_s_date_format_zero_padded() {
    assert_eq!(stamp(&MOMENT), "2023-05-21 11-05-59.012345");
    let late = Moment {
        year: 2026,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 60,
        microsecond: 999_999,
    };
    assert_eq!(stamp(&late), "2026-12-31 23-59-60.999999");
}

#[test]
fn a_capture_is_named_by_its_message_and_its_format_s_extension() {
    let at = stamp(&MOMENT);
    assert_eq!(
        file_name(Kind::Picture, PHOTO_FROM.identifier, &at, 1, "jpeg"),
        "Photo from 2023-05-21 11-05-59.012345.jpeg"
    );
    assert_eq!(
        file_name(Kind::Video, RECORDING_FROM.identifier, &at, 0, "webm"),
        "Recording from 2023-05-21 11-05-59.012345.webm"
    );
    // Upstream's German catalogue's translations (po/de.po).
    assert_eq!(
        file_name(Kind::Picture, "Foto von %s", &at, 1, "png"),
        "Foto von 2023-05-21 11-05-59.012345.png"
    );
    assert_eq!(Kind::ALL.map(Kind::message), [PHOTO_FROM, RECORDING_FROM]);
}

#[test]
fn a_taken_name_is_followed_by_numbered_ones() {
    let at = stamp(&MOMENT);
    assert_eq!(
        file_name(Kind::Picture, PHOTO_FROM.identifier, &at, 2, "jpeg"),
        "Photo from 2023-05-21 11-05-59.012345 (2).jpeg"
    );
    assert_eq!(
        file_name(Kind::Video, RECORDING_FROM.identifier, &at, 17, "webm"),
        "Recording from 2023-05-21 11-05-59.012345 (17).webm"
    );
}

#[test]
fn a_translation_that_cannot_name_a_file_gives_way_to_english() {
    let at = stamp(&MOMENT);
    for broken in [
        "Foto",
        "Foto von %s %s",
        "Foto/%s",
        "Foto von %d",
        "Foto von %s, 100%",
        "Foto\0%s",
        "Foto von {date}",
        "",
    ] {
        assert_eq!(
            file_name(Kind::Picture, broken, &at, 1, "jpeg"),
            "Photo from 2023-05-21 11-05-59.012345.jpeg",
            "{broken:?}"
        );
    }
}

/// Verifies: R9.2, R9.8. Technique: partition. Oracle: specification (a
/// placeholder is kept through every translation, the pseudo-locale's
/// too, and filled with the time). Over every pseudo-locale, which is
/// `en-XA` alone.
#[test]
fn a_pseudo_locale_s_message_names_a_file_with_its_time() {
    let at = stamp(&MOMENT);
    for pseudolocale in Pseudolocale::ALL {
        for (kind, message) in [(Kind::Picture, PHOTO_FROM), (Kind::Video, RECORDING_FROM)] {
            let translated = pseudolocale.translated(message.identifier);
            let name = file_name(kind, &translated, &at, 1, "jpeg");
            assert_eq!(
                name,
                format!("{}.jpeg", translated.replace("%s", &at)),
                "{}",
                Pseudolocale::plain(&translated)
            );
            assert!(pseudolocale.marked(&name), "{}", Pseudolocale::plain(&name));
        }
    }
}

/// Any moment GLib gives.
fn any_moment() -> impl Strategy<Value = Moment> {
    (
        (1_i32..=9999, 1_u8..=12, 1_u8..=31, 0_u8..=23),
        (0_u8..=59, 0_u8..=60, 0_u32..=999_999),
    )
        .prop_map(
            |((year, month, day, hour), (minute, second, microsecond))| Moment {
                year,
                month,
                day,
                hour,
                minute,
                second,
                microsecond,
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_name_is_never_a_path_and_always_holds_its_time_and_extension(
        kind in prop::sample::select(Kind::ALL.to_vec()),
        template in ".{0,40}",
        moment in any_moment(),
        attempt in 0_u32..1000,
        extension in prop::sample::select(vec!["jpeg", "png", "webm"]),
    ) {
        let at = stamp(&moment);
        let name = file_name(kind, &template, &at, attempt, extension);
        prop_assert!(!name.contains('/'));
        prop_assert!(!name.contains('\0'));
        prop_assert!(name.contains(&at));
        let ending = format!(".{extension}");
        prop_assert!(name.ends_with(&ending));
        prop_assert_eq!(stamp(&moment).len(), 26);
    }
}
