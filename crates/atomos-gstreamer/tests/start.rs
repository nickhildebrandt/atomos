// SPDX-License-Identifier: Apache-2.0

//! The start of `GStreamer` in a process of its own: used before it was
//! started, it is said as not started, and the types that register their
//! value transformations as they are first used are not there yet;
//! started, they are, with their transformations, every reading and every
//! later start is the first start's outcome, and the libraries are of the
//! series the list was read from, and its errors are said by their
//! codes' names, which it registers as it starts. One test, since the
//! start is the process's.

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
    atomos_gstreamer::started()
        .unwrap_or_else(|error| panic!("{}", atomos_gstreamer::said(&error)));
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
    every_code_is_named_as_gstreamer_names_it();
}

/// Each code of `GStreamer`'s error domains, which `GStreamer` registers as
/// its start's enumerations, named as `GStreamer` names it by
/// `atomos_journal::foreign`'s table, transcribed from `gsterror.h`; and an
/// error of `GStreamer`'s said by [`atomos_gstreamer::said`] by its code's
/// name, never its text, which names the file (REQ-SEC-250).
fn every_code_is_named_as_gstreamer_names_it() {
    use glib::prelude::StaticType as _;

    let registered = [
        ("gst-core-error-quark", gstreamer::CoreError::static_type()),
        (
            "gst-library-error-quark",
            gstreamer::LibraryError::static_type(),
        ),
        (
            "gst-resource-error-quark",
            gstreamer::ResourceError::static_type(),
        ),
        (
            "gst-stream-error-quark",
            gstreamer::StreamError::static_type(),
        ),
    ];
    for (domain, type_of) in registered {
        let values = glib::EnumClass::with_type(type_of)
            .unwrap_or_else(|| panic!("{domain}: no enumeration"));
        let mut counted = 0;
        for value in values.values() {
            if value.name().ends_with("_NUM_ERRORS") {
                assert_eq!(
                    atomos_journal::foreign::named(domain, value.value()),
                    None,
                    "{domain}"
                );
            } else {
                assert_eq!(
                    atomos_journal::foreign::named(domain, value.value()),
                    Some(value.name()),
                    "{domain}"
                );
                counted += 1;
            }
        }
        let (_, _, names) = atomos_journal::foreign::DOMAINS
            .iter()
            .find(|(table, _, _)| *table == domain)
            .unwrap_or_else(|| panic!("{domain}: no table"));
        assert_eq!(names.len(), counted, "{domain}");
    }
    let unfound = glib::Error::new(
        gstreamer::ResourceError::NotFound,
        "Could not open file \"/home/ada/quillwort.ogg\" for reading.",
    );
    assert_eq!(
        atomos_gstreamer::said(&unfound),
        "GST_RESOURCE_ERROR_NOT_FOUND (its text withheld)"
    );
}
