// SPDX-License-Identifier: GPL-3.0-or-later

//! Files's thumbnails without a helper: which files get a thumbnail and at
//! what size, what the client refuses before it starts anything, how each
//! of its errors says itself, and a thumbnail turned as its picture is
//! shown. The thumbnail made by the decode helper end to end is tested by
//! `atomos-picture-loader`'s own tests (`tests/thumbnails.rs`), against its
//! program.

use std::path::Path;
use std::time::Duration;

use atomos_confinement::launch;
use atomos_confinement::parent::Failure;
use atomos_files_model::thumbnail::{
    CONTENT_TYPES, Error, MAXIMUM_SIZE, Stop, Thumbnail, decodes, make, oriented, size_for_scale,
    thumbnailed,
};
use atomos_metadata::Orientation;
use atomos_picture::client;
use atomos_picture::protocol::{MAXIMUM_IMAGE_BYTES, Refusal, Sides};
use atomos_raster::{Channels, Sample};
use atomos_syscall::process::ChildStatus;
use atomos_syscall_process::process::Signal;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{prop_assert_eq, proptest};
use proptest::sample::select;
use proptest::strategy::Strategy as _;

/// Verifies: upstream's `nautilus_file_should_show_thumbnail` (decision
/// 0235). Technique: partition and boundary values. Oracle: upstream's
/// content types and its `thumbnail-limit` default, and the protocol's
/// longest file.
#[test]
fn png_and_jpeg_files_up_to_the_limit_are_thumbnailed_and_no_others() {
    assert_eq!(CONTENT_TYPES, ["image/png", "image/jpeg"]);
    assert!(decodes("image/png"));
    assert!(decodes("image/jpeg"));
    assert!(!decodes("image/gif"));
    assert!(!decodes("image/svg+xml"));
    assert!(!decodes("IMAGE/PNG"));
    // The limit is the caller's: upstream's default, 50 megabytes.
    let limit = 50_000_000;
    assert!(thumbnailed("image/png", 0, limit));
    assert!(thumbnailed("image/jpeg", limit, limit));
    assert!(!thumbnailed("image/jpeg", limit + 1, limit));
    assert!(!thumbnailed("text/plain", 10, limit));
    // A limit beyond what the helper reads is the helper's.
    assert!(thumbnailed("image/png", MAXIMUM_IMAGE_BYTES, u64::MAX));
    assert!(!thumbnailed("image/png", MAXIMUM_IMAGE_BYTES + 1, u64::MAX));
    assert!(!thumbnailed("image/png", 1, 0));
}

/// Verifies: upstream's `get_thumbnail_scale`. Technique: boundary values.
/// Oracle: the freedesktop thumbnail specification's sizes.
#[test]
fn thumbnails_are_made_at_the_size_of_the_largest_scale() {
    assert_eq!(
        [0, 1, 2, 3, 4, u32::MAX].map(size_for_scale),
        [256, 256, 512, 1024, 1024, 1024]
    );
    assert_eq!(MAXIMUM_SIZE, 1024);
}

/// Verifies: decision 0139 (the client says why) and decision 0247's
/// amendment of 2026-12-30 (a bound's refusal names its kind).
/// Technique: partition, one error of each kind. Oracle: the texts as the
/// person reads them.
#[test]
fn every_error_of_the_client_says_itself() {
    for (error, said) in [
        (
            Error::Size { size: 0 },
            "a thumbnail of 0 pixels was asked for; its longest side is 1 to 1024",
        ),
        (
            Error::Helper(client::Error::Refused {
                refusal: Refusal::Corrupt,
            }),
            "the decode helper made no frame: the decoder refused the picture",
        ),
        (
            Error::Helper(client::Error::Refused {
                refusal: Refusal::SideTooLong(Sides {
                    width: 70_000,
                    height: 10,
                }),
            }),
            "the decode helper made no frame: the picture declares a side longer than the helper \
             decodes",
        ),
        (
            Error::Helper(client::Error::Refused {
                refusal: Refusal::TooManyPixels(Some(Sides {
                    width: 20_000,
                    height: 20_000,
                })),
            }),
            "the decode helper made no frame: the picture needs more memory to decode than the \
             helper gives it",
        ),
        (
            Error::Helper(client::Error::Helper(Failure::Deadline {
                helper: client::NAME,
                within: Duration::ZERO,
            })),
            "the decode helper had not answered within 0ns, and was ended",
        ),
        (
            Error::Stopped,
            "the thumbnail's asker had gone: no decode helper was started",
        ),
        (
            Error::File(std::io::ErrorKind::NotFound.into()),
            "the picture could not be read for the decode helper",
        ),
        (
            Error::Noted(std::io::ErrorKind::Other.into()),
            "the decode helper could not be noted to be ended with its asker",
        ),
    ] {
        assert_eq!(error.to_string(), said);
    }
}

/// A test's directory.
fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// Verifies: decision 0139 (nothing started for what cannot be thumbnailed)
/// and Files's reading of the picture it hands the helper a sealed copy of
/// (decision 0247 as amended 2026-12-31). Technique: partition and
/// boundary values -- a size of nought and one past the largest, a missing
/// file, a device, a folder, a file past the protocol's longest. Oracle:
/// the protocol's bounds and the error kinds of the reading.
#[test]
fn what_cannot_be_thumbnailed_is_refused_before_a_helper_is_started() {
    let directory = directory();
    let image = directory.path().join("image.png");
    std::fs::write(&image, b"\x89PNG").expect("written");
    // No helper is there: each is refused before one would be started.
    let helper = Path::new("/nonexistent/atomos-picture-loader");
    let within = Duration::ZERO;
    for size in [0, MAXIMUM_SIZE + 1] {
        let refused = make(helper, &image, size, within, &Stop::default());
        assert!(
            matches!(refused, Err(Error::Size { size: refused }) if refused == size),
            "{refused:?}"
        );
    }
    let missing = make(
        helper,
        &directory.path().join("missing"),
        256,
        within,
        &Stop::default(),
    );
    assert!(
        matches!(&missing, Err(Error::File(source)) if source.kind() == std::io::ErrorKind::NotFound),
        "{missing:?}"
    );
    for special in [Path::new("/dev/null"), directory.path()] {
        let refused = make(helper, special, 256, within, &Stop::default());
        assert!(
            matches!(&refused, Err(Error::File(source)) if source.kind() == std::io::ErrorKind::InvalidInput),
            "{special:?}: {refused:?}"
        );
    }
    let large = directory.path().join("large.png");
    std::fs::File::create(&large)
        .and_then(|file| file.set_len(MAXIMUM_IMAGE_BYTES + 1))
        .expect("a sparse file");
    let refused = make(helper, &large, 256, within, &Stop::default());
    assert!(
        matches!(&refused, Err(Error::File(source)) if source.kind() == std::io::ErrorKind::FileTooLarge),
        "{refused:?}"
    );
    // A file within the limit is read; the helper that is not there is
    // said.
    let missing = make(helper, &image, 256, within, &Stop::default());
    assert!(
        matches!(
            missing,
            Err(Error::Helper(client::Error::Helper(Failure::Start { .. })))
        ),
        "{missing:?}"
    );
}

/// Verifies: a window that goes ends its thumbnails' helpers and starts
/// none any more (the line's a1175b5607c, carried onto the decode helper):
/// an asker that has gone has no helper started for it. Technique:
/// partition, a stop called before the call. Oracle: `Error::Stopped`,
/// where the helper, which is not there, would have been said as a failed
/// start.
#[test]
fn an_asker_that_has_gone_has_no_helper_started() {
    let directory = directory();
    let image = directory.path().join("image.png");
    std::fs::write(&image, b"\x89PNG").expect("written");
    let stop = Stop::default();
    stop.clone().stop();
    let made = make(
        Path::new("/nonexistent/atomos-picture-loader"),
        &image,
        256,
        Duration::ZERO,
        &stop,
    );
    assert!(matches!(made, Err(Error::Stopped)), "{made:?}");
}

/// Verifies: a helper running as its asker goes -- a window closed -- is
/// ended at once, before its deadline, and its call waits for it.
/// Technique: state transition, a helper that says it started and then
/// sleeps, stopped from another thread. Oracle: the call ends with the
/// helper's end by `SIGKILL`, which only its reaping tells, never with the
/// deadline's.
#[test]
fn a_helper_running_as_its_asker_goes_is_ended_and_waited_for() {
    let directory = directory();
    let started = directory.path().join("started");
    atomos_testkit::told::pipe(&started);
    let helper = directory.path().join("helper");
    // Written by a process of its own, never through a descriptor a fork
    // of this test could hold open for writing (§5d rule 36).
    atomos_testkit::executable::write(
        &helper,
        format!(
            "#!/bin/sh\necho started > '{}'\nexec /bin/sleep 3604\n",
            started.display()
        ),
        0o755,
    );
    let image = directory.path().join("image.png");
    std::fs::write(&image, b"\x89PNG").expect("written");
    let stop = Stop::default();
    let asker = stop.clone();
    // A deadline of its own, an answer's: a stop that ended nothing fails
    // the test as the deadline's end, never as a wait without one.
    let call =
        std::thread::spawn(move || make(&helper, &image, 256, Timeout::Answer.duration(), &asker));
    assert_eq!(
        atomos_testkit::told::told("the helper's start", &started, Timeout::Answer),
        "started\n"
    );
    stop.stop();
    let made = call.join().expect("the call ended");
    assert!(
        matches!(
            &made,
            Err(Error::Helper(client::Error::Helper(Failure::Ended {
                ending: launch::Ending(ChildStatus::Killed(Signal::KILL)),
                ..
            })))
        ),
        "{made:?}"
    );
}

/// A thumbnail of `width` by `height` grey pixels, each its own number:
/// the pixel at (x, y) is `y * width + x`, so that where each lands names
/// where it came from.
fn numbered(width: u32, height: u32) -> Thumbnail {
    Thumbnail {
        width,
        height,
        stride: width,
        channels: Channels::Grey,
        sample: Sample::U8,
        pixels: (0..width * height)
            .map(|at| u8::try_from(at).expect("a small picture"))
            .collect(),
    }
}

/// Verifies: CIPA DC-008-2023's tag 0x0112 as decision 0233 reads it: a
/// thumbnail is turned as the Image Viewer shows the picture. Technique:
/// one case of each of the eight orientations. Oracle: CIPA's table of
/// where the stored picture's first row and column lie when it is shown,
/// written out for a picture of 3 by 2 pixels numbered 0 to 5 row by row.
#[test]
fn a_thumbnail_is_turned_as_each_exif_orientation_shows_its_picture() {
    // Stored:  0 1 2
    //          3 4 5
    let shown: [(u16, (u32, u32), [u8; 6]); 8] = [
        (1, (3, 2), [0, 1, 2, 3, 4, 5]),
        (2, (3, 2), [2, 1, 0, 5, 4, 3]),
        (3, (3, 2), [5, 4, 3, 2, 1, 0]),
        (4, (3, 2), [3, 4, 5, 0, 1, 2]),
        (5, (2, 3), [0, 3, 1, 4, 2, 5]),
        (6, (2, 3), [3, 0, 4, 1, 5, 2]),
        (7, (2, 3), [5, 2, 4, 1, 3, 0]),
        (8, (2, 3), [2, 5, 1, 4, 0, 3]),
    ];
    for (exif, (width, height), pixels) in shown {
        let orientation = Orientation::of_exif(exif).expect("an orientation");
        let turned = oriented(&numbered(3, 2), orientation);
        assert_eq!(
            (turned.width, turned.height, turned.stride),
            (width, height, width),
            "{exif}"
        );
        assert_eq!(turned.pixels, pixels, "{exif}");
        assert_eq!(
            (turned.channels, turned.sample),
            (Channels::Grey, Sample::U8)
        );
    }
}

/// Every orientation.
fn orientations() -> impl proptest::strategy::Strategy<Value = Orientation> {
    select((1..=8).collect::<Vec<u16>>())
        .prop_map(|exif| Orientation::of_exif(exif).expect("an orientation"))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: the dihedral group's law (decision 0233's `Orientation`):
    /// turning by one orientation and then another is turning by the two
    /// composed, for pixels of every channels and samples a thumbnail has.
    /// Technique: property.
    /// Oracle: `Orientation::then`, the group's own composition.
    #[test]
    fn turning_twice_is_turning_once_by_the_orientations_composed(
        first in orientations(),
        second in orientations(),
        width in 1..=9_u32,
        height in 1..=9_u32,
        channels in select(vec![Channels::Grey, Channels::GreyAlpha, Channels::Rgb, Channels::Rgba]),
        sample in select(vec![Sample::U8, Sample::U16_WHOLE]),
    ) {
        let bytes = u32::try_from(channels.count() * sample.bytes()).expect("a few bytes");
        let thumbnail = Thumbnail {
            width,
            height,
            stride: width * bytes,
            channels,
            sample,
            pixels: (0..width * height * bytes)
                .map(|at| u8::try_from(at % 251).expect("a byte"))
                .collect(),
        };
        let twice = oriented(&oriented(&thumbnail, first), second);
        prop_assert_eq!(twice, oriented(&thumbnail, first.then(second)));
    }
}

/// Verifies: the turn's totality: a thumbnail whose rows are shorter than
/// its sides -- which the client's checked frame never is -- is turned
/// without a panic, the pixels its rows lack nought. Technique: boundary
/// values. Oracle: the numbered pixels.
#[test]
fn a_thumbnail_short_of_its_pixels_is_turned_with_the_ones_it_lacks_nought() {
    let mut short = numbered(3, 2);
    short.pixels.truncate(4);
    let turned = oriented(&short, Orientation::UPRIGHT);
    assert_eq!(turned.pixels, [0, 1, 2, 3, 0, 0]);
}
