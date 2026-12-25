// SPDX-License-Identifier: GPL-3.0-or-later

//! A camera as `PipeWire` describes it: its key, name, location, rotation
//! and whether it sees infrared (`aperture/src/utils.rs:219-266`,
//! `test_is_infrared`, ported as rows), the cameras listed in one order
//! whatever order they arrive in, the one chosen first and the one after.

use std::collections::BTreeMap;

use atomos_camera_model::camera::{
    self, Camera, INFRARED_FORMAT, LOCATION, Location, NODE_NAME, NODE_NICK, ROTATION, described,
    following, listed,
};
use atomos_camera_model::mode::{Encoding, Offer, Rate};
use atomos_camera_model::orientation::Rotation;
use proptest::prelude::*;

/// A node's properties.
fn properties(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

/// An offer of `encoding` in `format`, 640 by 480 at 30 frames a second.
fn vga(encoding: Encoding, format: Option<&str>) -> Offer {
    Offer {
        encoding,
        format: format.map(str::to_owned),
        width: 640,
        height: 480,
        rates: vec![Rate::new(30, 1).unwrap_or_else(|| panic!("30/1 is a rate"))],
    }
}

/// A camera keyed `key`, named `name`, at `location`.
fn camera(key: &str, name: &str, location: Location) -> Camera {
    Camera {
        key: key.to_owned(),
        name: name.to_owned(),
        location,
        rotation: Rotation::Upright,
        infrared: false,
    }
}

#[test]
fn a_location_is_read_as_upstream_reads_it() {
    let rows = [
        ("Front", Location::Front),
        ("front", Location::Front),
        ("0", Location::Front),
        ("Back", Location::Back),
        ("back", Location::Back),
        ("1", Location::Back),
        ("External", Location::External),
        ("external", Location::External),
        ("2", Location::External),
        ("FRONT", Location::Unknown),
        ("", Location::Unknown),
        ("3", Location::Unknown),
    ];
    for (value, location) in rows {
        assert_eq!(Location::of(value), location, "{value:?}");
    }
    assert_eq!(
        Location::ALL.map(Location::word),
        ["front", "back", "external", "unknown"]
    );
    assert_eq!(Location::default(), Location::Unknown);
}

#[test]
fn a_video_source_is_described_by_its_node_s_properties() {
    let found = described(
        "Integrated Camera",
        &properties(&[
            (NODE_NAME, "libcamera_input.front"),
            (LOCATION, "front"),
            (ROTATION, "180"),
        ]),
        &[vga(Encoding::Raw, Some("NV12"))],
    );
    assert_eq!(
        found,
        Some(Camera {
            key: "libcamera_input.front".to_owned(),
            name: "Integrated Camera".to_owned(),
            location: Location::Front,
            rotation: Rotation::Half,
            infrared: false,
        })
    );
    // A UVC camera through V4L2: no location, no rotation; an unnamed one
    // is called by its node's name; a rotation libcamera does not write
    // is none.
    let plain = described(
        "",
        &properties(&[(NODE_NAME, "v4l2_input.usb"), (ROTATION, "45")]),
        &[vga(Encoding::Jpeg, None)],
    );
    assert_eq!(
        plain,
        Some(camera(
            "v4l2_input.usb",
            "v4l2_input.usb",
            Location::Unknown
        ))
    );
    // No node name, or an empty one: no camera.
    assert_eq!(described("Camera", &properties(&[]), &[]), None);
    assert_eq!(
        described("Camera", &properties(&[(NODE_NAME, "")]), &[]),
        None
    );
}

#[test]
fn a_camera_of_grey_frames_alone_or_named_ir_is_infrared() {
    let infrared = |name: &str, nick: &str, offers: &[Offer]| {
        described(
            name,
            &properties(&[(NODE_NAME, "node"), (NODE_NICK, nick)]),
            offers,
        )
        .map(|found| found.infrared)
    };
    let grey = vga(Encoding::Raw, Some(INFRARED_FORMAT));
    let grey_jpeg = vga(Encoding::Jpeg, Some(INFRARED_FORMAT));
    let colour = vga(Encoding::Raw, Some("YV12"));
    let any_raw = vga(Encoding::Raw, None);
    // utils.rs:222-239: grey JPEG, grey raw, and both, are infrared.
    assert_eq!(
        infrared("Camera", "", std::slice::from_ref(&grey_jpeg)),
        Some(true)
    );
    assert_eq!(
        infrared("Camera", "", std::slice::from_ref(&grey)),
        Some(true)
    );
    assert_eq!(
        infrared("Camera", "", &[grey_jpeg.clone(), grey.clone()]),
        Some(true)
    );
    // utils.rs:240-258: grey beside a colour, a colour, raw of any format,
    // and grey JPEG beside raw of any format, are not.
    assert_eq!(
        infrared("Camera", "", &[grey.clone(), colour.clone()]),
        Some(false)
    );
    assert_eq!(infrared("Camera", "", &[colour]), Some(false));
    assert_eq!(
        infrared("Camera", "", std::slice::from_ref(&any_raw)),
        Some(false)
    );
    assert_eq!(
        infrared("Camera", "", &[grey_jpeg, any_raw.clone()]),
        Some(false)
    );
    // A camera that offers nothing is not called infrared for it.
    assert_eq!(infrared("Camera", "", &[]), Some(false));
    // device_provider.rs:428-430: "IR" as a word of the name or the nick.
    for named in ["IR Camera", "Integrated IR Camera", "Camera IR"] {
        assert_eq!(
            infrared(named, "", std::slice::from_ref(&any_raw)),
            Some(true),
            "{named}"
        );
        assert_eq!(
            infrared("Camera", named, std::slice::from_ref(&any_raw)),
            Some(true),
            "{named}"
        );
    }
    for named in ["IRIS Camera", "Camera IRx", "MIRROR"] {
        assert_eq!(
            infrared(named, named, std::slice::from_ref(&any_raw)),
            Some(false),
            "{named}"
        );
    }
}

#[test]
fn the_list_leaves_out_infrared_and_duplicates_and_orders_by_location_and_name() {
    let mut infrared = camera("ir", "A Infrared", Location::Front);
    infrared.infrared = true;
    let cameras = vec![
        camera("usb-2", "Webcam", Location::Unknown),
        camera("back", "Back Camera", Location::Back),
        infrared,
        camera("usb-1", "Another Webcam", Location::Unknown),
        camera("ext", "Dock Camera", Location::External),
        camera("front", "Front Camera", Location::Front),
        camera("usb-1", "Zeta Webcam", Location::Unknown),
    ];
    let keys: Vec<String> = listed(cameras).into_iter().map(|found| found.key).collect();
    assert_eq!(keys, ["front", "back", "ext", "usb-1", "usb-2"]);
    assert_eq!(listed(Vec::new()), Vec::<Camera>::new());
}

/// Verifies: R23.4. Technique: partition. Oracle: specification (the one
/// order of names, decision 0205: numbers by value, accents after the
/// letters).
#[test]
fn cameras_of_one_location_are_in_the_desktops_one_order_of_names() {
    let cameras = vec![
        camera("c", "Webcam 10", Location::Unknown),
        camera("b", "Webcam 2", Location::Unknown),
        camera("a", "\u{C9}cran", Location::Unknown),
        camera("d", "ecran", Location::Unknown),
    ];
    let keys: Vec<String> = listed(cameras).into_iter().map(|found| found.key).collect();
    assert_eq!(keys, ["d", "a", "b", "c"]);
}

#[test]
fn of_one_device_listed_twice_the_least_description_stays_in_every_order() {
    let turned = Camera {
        rotation: Rotation::Quarter,
        ..camera("usb", "Webcam", Location::Unknown)
    };
    let upright = camera("usb", "Webcam", Location::Unknown);
    for arrived in [
        vec![turned.clone(), upright.clone()],
        vec![upright.clone(), turned.clone()],
    ] {
        assert_eq!(listed(arrived), std::slice::from_ref(&upright));
    }
}

#[test]
fn the_camera_shown_first_is_the_last_used_then_one_facing_the_person() {
    let cameras = [
        camera("usb", "Webcam", Location::Unknown),
        camera("front", "Front", Location::Front),
        camera("back", "Back", Location::Back),
    ];
    let key = |found: Option<&Camera>| found.map(|found| found.key.clone());
    assert_eq!(
        key(camera::chosen(&cameras, "back", "")),
        Some("back".to_owned())
    );
    assert_eq!(
        key(camera::chosen(&cameras, "gone", "")),
        Some("front".to_owned())
    );
    assert_eq!(
        key(camera::chosen(&cameras, "", "")),
        Some("front".to_owned())
    );
    assert_eq!(
        key(camera::chosen(&cameras[..1], "gone", "")),
        Some("usb".to_owned())
    );
    assert_eq!(camera::chosen(&[], "usb", ""), None);
}

#[test]
fn a_camera_that_failed_is_chosen_only_where_no_other_is_listed() {
    let cameras = [
        camera("usb", "Webcam", Location::Unknown),
        camera("front", "Front", Location::Front),
    ];
    let key = |found: Option<&Camera>| found.map(|found| found.key.clone());
    assert_eq!(
        key(camera::chosen(&cameras, "front", "front")),
        Some("usb".to_owned()),
        "not even as the last one used"
    );
    assert_eq!(
        key(camera::chosen(&cameras, "", "usb")),
        Some("front".to_owned())
    );
    assert_eq!(
        key(camera::chosen(&cameras[..1], "", "usb")),
        Some("usb".to_owned()),
        "alone, it is tried again"
    );
}

#[test]
fn switching_goes_to_the_next_camera_and_round_again() {
    let cameras = [
        camera("one", "One", Location::Front),
        camera("two", "Two", Location::Back),
        camera("three", "Three", Location::Unknown),
    ];
    let key = |current: &str| following(&cameras, current).map(|found| found.key.clone());
    assert_eq!(key("one"), Some("two".to_owned()));
    assert_eq!(key("two"), Some("three".to_owned()));
    assert_eq!(key("three"), Some("one".to_owned()));
    assert_eq!(key("gone"), Some("one".to_owned()));
    assert_eq!(following(&[], "one"), None);
    assert_eq!(
        following(&cameras[..1], "one").map(|found| found.key.clone()),
        Some("one".to_owned())
    );
}

/// Any camera of a few keys and names, so that duplicates occur.
fn any_camera() -> impl Strategy<Value = Camera> {
    (
        prop::sample::select(vec!["a", "b", "c", "d"]),
        prop::sample::select(vec!["Front", "Webcam", "Dock", ""]),
        prop::sample::select(Location::ALL.to_vec()),
        prop::sample::select(Rotation::ALL.to_vec()),
        any::<bool>(),
    )
        .prop_map(|(key, name, location, rotation, infrared)| Camera {
            key: key.to_owned(),
            name: name.to_owned(),
            location,
            rotation,
            infrared,
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn the_list_is_the_same_in_every_order_the_cameras_arrive_in(
        (cameras, shuffled) in prop::collection::vec(any_camera(), 0..8)
            .prop_flat_map(|cameras| (Just(cameras.clone()), Just(cameras).prop_shuffle()))
    ) {
        let first = listed(cameras.clone());
        prop_assert_eq!(&first, &listed(shuffled));
        prop_assert!(first.iter().all(|found| !found.infrared));
        let mut keys: Vec<&str> = first.iter().map(|found| found.key.as_str()).collect();
        let listed_keys = keys.len();
        keys.sort_unstable();
        keys.dedup();
        prop_assert_eq!(keys.len(), listed_keys);
        prop_assert!(cameras.iter().filter(|found| !found.infrared).all(|found| keys.contains(&found.key.as_str())));
    }

    #[test]
    fn a_listed_camera_is_always_chosen_and_the_failed_one_only_alone(
        cameras in prop::collection::vec(any_camera(), 0..8).prop_map(listed),
        last in prop::sample::select(vec!["a", "b", "c", "d", ""]),
        failed in prop::sample::select(vec!["a", "b", "c", "d", ""]),
    ) {
        let found = camera::chosen(&cameras, last, failed);
        prop_assert_eq!(found.is_some(), !cameras.is_empty());
        if let Some(found) = found {
            let alone = cameras.iter().all(|other| other.key == failed);
            prop_assert!(found.key != failed || alone, "{} failed, and others are listed", failed);
            let last_listed = cameras.iter().any(|other| other.key == last && other.key != failed);
            prop_assert!(!last_listed || found.key == last, "the last one used, {}, is listed", last);
        }
    }
}
