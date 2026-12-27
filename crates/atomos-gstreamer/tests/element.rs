// SPDX-License-Identifier: Apache-2.0

//! An element made with its settings, in a process of its own that starts
//! `GStreamer`: each setting read by its property's own type, and every
//! way a setting or an element is refused said with what was refused.

use atomos_gstreamer::element::{Unconfigured, configured};
use gstreamer::prelude::*;

/// Verifies: R22.20. Technique: partition. Oracle: specification.
///
/// Decision 0296 point 6: an explicit graph, each element given the
/// catalogue's settings. The classes of a setting -- a number, an
/// enumeration by its nick, a truth value, a 64-bit number; a property the
/// element lacks, a value its type cannot read, a property only read; an
/// element no plugin has: each property read back as written, and each
/// refusal naming the element, the property and the value.
#[test]
fn an_element_is_configured_with_its_settings_read_as_its_properties_types() {
    atomos_gstreamer::start();
    if let Err(error) = atomos_gstreamer::started() {
        panic!("GStreamer does not start: {}", atomos_error::said(&error));
    }
    let queue = configured(
        "queue",
        &[
            ("max-size-buffers", "3".to_owned()),
            ("leaky", "downstream".to_owned()),
            ("silent", "true".to_owned()),
            ("max-size-time", "5".to_owned()),
        ],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(queue.property::<u32>("max-size-buffers"), 3);
    assert!(queue.property::<bool>("silent"));
    assert_eq!(queue.property::<u64>("max-size-time"), 5);
    assert_eq!(
        queue
            .property_value("leaky")
            .serialize()
            .map(|text| text.to_string())
            .ok()
            .as_deref(),
        Some("downstream")
    );
    match configured("queue", &[("nothing-of-a-queue", "1".to_owned())]) {
        Err(Unconfigured::Unset {
            element: "queue",
            property: "nothing-of-a-queue",
            value,
        }) => assert_eq!(value, "1"),
        other => panic!("{other:?}"),
    }
    match configured("queue", &[("max-size-buffers", "many".to_owned())]) {
        Err(error @ Unconfigured::Unset { .. }) => {
            assert_eq!(error.to_string(), "queue takes no max-size-buffers of many");
        }
        other => panic!("{other:?}"),
    }
    match configured("queue", &[("current-level-buffers", "1".to_owned())]) {
        Err(Unconfigured::Unset {
            property: "current-level-buffers",
            ..
        }) => {}
        other => panic!("a property only read is no setting: {other:?}"),
    }
    match configured("atomos-no-such-element", &[]) {
        Err(error @ Unconfigured::Made { .. }) => {
            let said = atomos_error::said(&error);
            assert!(
                said.starts_with("GStreamer could not make the element atomos-no-such-element"),
                "{said}"
            );
        }
        other => panic!("{other:?}"),
    }
}
