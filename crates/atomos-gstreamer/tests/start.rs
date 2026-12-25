// SPDX-License-Identifier: Apache-2.0

//! The start of `GStreamer` in a process of its own: used before it was
//! started, it is said as not started, and the types that register their
//! value transformations as they are first used are not there yet;
//! started, they are, with their transformations, every reading and every
//! later start is the first start's outcome, and the libraries are of the
//! series the list was read from. One test, since the start is the
//! process's.

/// The types of `GStreamer`'s base libraries that [`atomos_gstreamer::start`]
/// registers, by name, each with the type it transforms into or from.
const REGISTERED: [(&str, Direction); 2] = [
    ("GstVideoTimeCode", Direction::Both),
    ("GstEncodingProfile", Direction::FromString),
];

/// Which transformations with a string a type registers.
#[derive(Clone, Copy)]
enum Direction {
    /// To a string and from one.
    Both,
    /// From a string alone.
    FromString,
}

/// Verifies: R12.4. Technique: state transition -- the process read before
/// its start, after it and after a second. Oracle: specification -- used
/// before the start, `GStreamer` is said unstarted and the list's types are
/// absent; after, it is started, each type is there with its
/// transformations, a second start changes nothing, and the libraries are
/// of the series the list was read from.
#[test]
fn gstreamer_is_started_once_with_every_lazy_transformation_and_said_unstarted_before() {
    let unstarted = atomos_gstreamer::started()
        .err()
        .unwrap_or_else(|| panic!("GStreamer is said started before its start"));
    assert_eq!(
        unstarted.kind::<gstreamer::LibraryError>(),
        Some(gstreamer::LibraryError::Init)
    );
    assert_eq!(
        unstarted.message(),
        "GStreamer was used before its program started it"
    );
    for (name, _) in REGISTERED {
        assert_eq!(glib::Type::from_name(name), None, "{name} before the start");
    }

    let _start = atomos_gstreamer::start();
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, direction) in REGISTERED {
        let registered =
            glib::Type::from_name(name).unwrap_or_else(|| panic!("{name} after the start"));
        assert!(
            glib::Value::type_transformable(glib::Type::STRING, registered),
            "{name} from a string"
        );
        assert_eq!(
            glib::Value::type_transformable(registered, glib::Type::STRING),
            matches!(direction, Direction::Both),
            "{name} to a string"
        );
    }
    let _again = atomos_gstreamer::start();
    assert_eq!(atomos_gstreamer::started(), Ok(()));

    let (major, minor, _, _) = gstreamer::version();
    assert_eq!(
        (major, minor),
        atomos_gstreamer::READ_FROM,
        "GStreamer's series"
    );
    let (major, minor, _, _) = gstreamer_pbutils::plugins_base_version();
    assert_eq!(
        (major, minor),
        atomos_gstreamer::READ_FROM,
        "the base plugins' series"
    );
}
