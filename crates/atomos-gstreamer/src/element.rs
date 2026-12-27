// SPDX-License-Identifier: Apache-2.0

//! An element made with its settings: the one way every graph of atomos
//! gives an element what the catalogue of encodings
//! (`atomos_encoding`) says -- each setting a property's name and its
//! value as `GStreamer` reads it from text, read by the property's own
//! type, whichever library the element drives. The Camera and the Sound
//! Recorder build their recording graphs by it, element by element
//! (decision 0296 point 6: no `encodebin`).

use glib::prelude::*;
use gstreamer::prelude::*;

/// Why an element could not be made with its settings.
#[derive(Debug, thiserror::Error)]
pub enum Unconfigured {
    /// `GStreamer` could not make the element: no plugin installed has it.
    #[error("GStreamer could not make the element {element}")]
    Made {
        /// The element's factory.
        element: &'static str,
        /// What `GStreamer` said.
        #[source]
        source: glib::BoolError,
    },
    /// The element has no property of a setting that can be written once
    /// it is made, or the property takes not the value.
    #[error("{element} takes no {property} of {value}")]
    Unset {
        /// The element's factory.
        element: &'static str,
        /// The property.
        property: &'static str,
        /// The value, as text.
        value: String,
    },
}

/// The element `name` makes, with `settings`, each a property's name and
/// its value as `GStreamer` reads it from text (the catalogue's,
/// `atomos_encoding::encoder`): an enumeration by its nick, a number by
/// its digits.
///
/// # Errors
///
/// Where the element is not installed, or has no property of a setting
/// that can be written once it is made, or takes not its value.
pub fn configured(
    name: &'static str,
    settings: &[(&'static str, String)],
) -> Result<gstreamer::Element, Unconfigured> {
    let element = gstreamer::ElementFactory::make(name)
        .build()
        .map_err(|source| Unconfigured::Made {
            element: name,
            source,
        })?;
    for (property, value) in settings {
        let unset = || Unconfigured::Unset {
            element: name,
            property,
            value: value.clone(),
        };
        let spec = element
            .find_property(property)
            .filter(|spec| {
                let flags = spec.flags();
                flags.contains(glib::ParamFlags::WRITABLE)
                    && !flags.contains(glib::ParamFlags::CONSTRUCT_ONLY)
            })
            .ok_or_else(unset)?;
        let read = glib::Value::deserialize_with_pspec(value, &spec).map_err(|_| unset())?;
        element.set_property_from_value(property, &read);
    }
    Ok(element)
}
