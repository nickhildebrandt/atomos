// SPDX-License-Identifier: GPL-3.0-or-later

//! The correction of a sensor's mounting and the viewfinder's mirror: the
//! rotations libcamera writes, and each orientation's `videoflip`
//! direction held to the turn and mirror it stands for, pixel by pixel.

use atomos_camera_model::camera::{Camera, Location};
use atomos_camera_model::orientation::{self, Orientation, Rotation};
use proptest::prelude::*;

#[test]
fn a_rotation_is_read_as_libcamera_writes_it() {
    for rotation in Rotation::ALL {
        assert_eq!(
            rotation.degrees().to_string().parse::<Rotation>(),
            Ok(rotation)
        );
    }
    assert_eq!(Rotation::ALL.map(Rotation::degrees), [0, 90, 180, 270]);
    assert_eq!(Rotation::default(), Rotation::Upright);
    for written in ["", "45", "360", "-90", " 90", "90.0"] {
        let error = written
            .parse::<Rotation>()
            .expect_err("libcamera writes only four angles");
        assert_eq!(error.written, written);
    }
    let error = "45".parse::<Rotation>().expect_err("45 is no rotation");
    assert_eq!(
        atomos_error::said(&error),
        "45 is no rotation of a camera: libcamera writes 0, 90, 180 or 270"
    );
}

#[test]
fn every_orientation_has_its_videoflip_direction() {
    let table: Vec<(u32, bool, &str)> = [false, true]
        .into_iter()
        .flat_map(|mirrored| {
            Rotation::ALL.map(|rotation| {
                (
                    rotation.degrees(),
                    mirrored,
                    Orientation { rotation, mirrored }.word(),
                )
            })
        })
        .collect();
    assert_eq!(
        table,
        [
            (0, false, "identity"),
            (90, false, "90l"),
            (180, false, "180"),
            (270, false, "90r"),
            (0, true, "horiz"),
            (90, true, "ur-ll"),
            (180, true, "vert"),
            (270, true, "ul-lr"),
        ]
    );
}

/// A camera at `location`, mounted at `rotation`.
fn mounted(location: Location, rotation: Rotation) -> Camera {
    Camera {
        key: "v4l2_input.test".to_owned(),
        name: "Test Camera".to_owned(),
        location,
        rotation,
        infrared: false,
    }
}

#[test]
fn a_capture_is_turned_and_never_mirrored() {
    for location in Location::ALL {
        for rotation in Rotation::ALL {
            assert_eq!(
                orientation::saved(&mounted(location, rotation)),
                Orientation {
                    rotation,
                    mirrored: false
                }
            );
        }
    }
}

#[test]
fn the_viewfinder_mirrors_every_camera_but_one_facing_away() {
    let mirrored = |mirror| -> Vec<bool> {
        Location::ALL
            .into_iter()
            .map(|location| {
                orientation::viewfinder_mirrored(&mounted(location, Rotation::Upright), mirror)
            })
            .collect()
    };
    assert_eq!(mirrored(true), [true, false, true, true]);
    // The person's mirror turned off shows every camera as it sees.
    assert_eq!(mirrored(false), [false; 4]);
}

#[test]
fn the_viewfinder_turns_every_camera_as_its_pictures_and_mirrors_as_the_setting_says() {
    for location in Location::ALL {
        for rotation in Rotation::ALL {
            let camera = mounted(location, rotation);
            for mirror in [true, false] {
                assert_eq!(
                    orientation::viewfinder(&camera, mirror),
                    Orientation {
                        rotation,
                        mirrored: mirror && location != Location::Back,
                    }
                );
            }
        }
    }
}

/// Where `videoflip`'s direction `word` takes the pixel `(x, y)` of a
/// frame `width` by `height`: `GStreamer`'s `GstVideoOrientationMethod`s.
fn flipped(word: &str, width: u32, height: u32, (x, y): (u32, u32)) -> (u32, u32) {
    match word {
        "identity" => (x, y),
        "90r" => (height - 1 - y, x),
        "180" => (width - 1 - x, height - 1 - y),
        "90l" => (y, width - 1 - x),
        "horiz" => (width - 1 - x, y),
        "vert" => (x, height - 1 - y),
        "ul-lr" => (y, x),
        "ur-ll" => (height - 1 - y, width - 1 - x),
        other => panic!("{other} is no direction of videoflip's"),
    }
}

/// Where the correction takes the pixel: turned counter-clockwise a
/// quarter at a time, then mirrored left to right in the turned frame.
fn corrected(orientation: Orientation, width: u32, height: u32, pixel: (u32, u32)) -> (u32, u32) {
    let quarters = orientation.rotation.degrees() / 90;
    let (mut size, mut at) = ((width, height), pixel);
    for _ in 0..quarters {
        at = (at.1, size.0 - 1 - at.0);
        size = (size.1, size.0);
    }
    if orientation.mirrored {
        at = (size.0 - 1 - at.0, at.1);
    }
    at
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_direction_moves_each_pixel_as_its_turn_and_mirror_do(
        rotation in prop::sample::select(Rotation::ALL.to_vec()),
        mirrored in any::<bool>(),
        (width, height, x, y) in (1_u32..64, 1_u32..64)
            .prop_flat_map(|(width, height)| (Just(width), Just(height), 0..width, 0..height)),
    ) {
        let orientation = Orientation { rotation, mirrored };
        prop_assert_eq!(
            flipped(orientation.word(), width, height, (x, y)),
            corrected(orientation, width, height, (x, y))
        );
    }
}
