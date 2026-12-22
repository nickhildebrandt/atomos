// SPDX-License-Identifier: GPL-3.0-or-later

//! Where pictures and sound come from: the cameras the `PipeWire` remote
//! the portal opened shows, listed by `GStreamer`'s device provider for
//! `PipeWire`, and the microphone a video records its sound from.
//!
//! Upstream listed the cameras the same way (aperture's
//! `device_provider.rs`): the provider is handed the portal's descriptor
//! before it starts, lists the devices of class `Video/Source` and says on
//! its bus each one plugged in or out; and each device makes its own
//! source, a `pipewiresrc` on the same descriptor with the camera's node
//! as its target. Which device is a camera, and in which order they are
//! shown, is the model's ([`atomos_camera_model::camera`]).
//!
//! Whether the camera's node comes from `PipeWire`'s V4L2 plugin -- a USB
//! camera -- or from `pipewire-libcamera` -- a sensor behind an image
//! signal processor, as many laptops since 2022 have -- is `PipeWire`'s
//! and the session manager's to decide; the program sees a node either
//! way, and reads its rotation and location where libcamera gives them.
//!
//! The sound of a video is the session's default microphone, reached by
//! the `PulseAudio` protocol `PipeWire` serves, as the Sound Recorder
//! reaches it (decision 0111): the microphone has no portal, and its
//! source names itself to the sound server with the app's icon. A test
//! hands the window a provider of its own and a test tone instead.

use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};

use atomos_camera_model::camera::{self, Camera};
use atomos_camera_model::path::{CONVERTERS, JPEG_DECODERS, Unit};
use gstreamer::prelude::*;

use crate::modes;
use crate::settings::SCHEMA;

/// Makes the microphone's source.
pub type Maker = fn() -> Result<gstreamer::Element, glib::BoolError>;

/// The provider of the cameras and the microphone a window records from,
/// the decoders of a camera's JPEG frames, and the converters of a format
/// GTK does not take.
#[derive(Debug, Clone, Copy)]
pub struct Devices {
    /// The factory of the device provider that lists the cameras.
    pub provider: &'static str,
    /// Makes the source of a video's sound.
    pub microphone: Maker,
    /// The decoders of a JPEG camera's frames by their factories, the
    /// first `GStreamer` has taken first.
    pub jpeg_decoders: &'static [(&'static str, Unit)],
    /// The converters of a format GTK takes neither as a DMA-BUF nor from
    /// system memory, each a chain of factories, the first that can taken
    /// first; the processor's `videoconvert` where none can.
    pub converters: &'static [(&'static [&'static str], Unit)],
}

/// The session's own: `PipeWire`'s cameras, the default microphone, and
/// the graphics processor's decoder of JPEG and converters before the
/// processor's.
pub const SESSION: Devices = Devices {
    provider: "pipewiredeviceprovider",
    microphone,
    jpeg_decoders: &JPEG_DECODERS,
    converters: &CONVERTERS,
};

impl Default for Devices {
    /// The session's own.
    fn default() -> Self {
        SESSION
    }
}

/// Why the cameras could not be listed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `GStreamer` has no such device provider: its plugin is missing.
    #[error("GStreamer has no device provider {provider}")]
    Missing {
        /// The provider's factory.
        provider: &'static str,
    },
    /// The provider takes no `PipeWire` remote: it would reach the
    /// session's graph past the portal (the rulebook, R22.22).
    #[error("the device provider {provider} takes no PipeWire remote from the portal")]
    Unportaled {
        /// The provider's factory.
        provider: &'static str,
    },
    /// The provider could not start: it reached no `PipeWire`.
    #[error("the device provider {provider} could not start")]
    Unstarted {
        /// The provider's factory.
        provider: &'static str,
        /// Why.
        #[source]
        source: glib::BoolError,
    },
}

/// A camera the provider lists: the model's description and the device
/// that makes its source.
#[derive(Debug, Clone)]
pub struct Listed {
    /// What the model knows of it.
    pub camera: Camera,
    /// The device.
    pub device: gstreamer::Device,
}

/// The provider of `devices`, handed the portal's `remote` and started.
/// Blocking, as it waits for `PipeWire`'s first answer: on a worker thread.
///
/// # Errors
///
/// Where the provider's plugin is missing, it takes no remote, or it cannot
/// start.
pub fn started(devices: Devices, remote: &OwnedFd) -> Result<gstreamer::DeviceProvider, Error> {
    let provider =
        gstreamer::DeviceProviderFactory::by_name(devices.provider).ok_or(Error::Missing {
            provider: devices.provider,
        })?;
    if !provider.has_property_with_type("fd", i32::static_type()) {
        return Err(Error::Unportaled {
            provider: devices.provider,
        });
    }
    provider.set_property("fd", remote.as_raw_fd());
    provider.start().map_err(|source| Error::Unstarted {
        provider: devices.provider,
        source,
    })?;
    Ok(provider)
}

/// The cameras `provider` lists now, in the model's order: infrared
/// cameras and duplicates left out.
#[must_use]
pub fn cameras(provider: &gstreamer::DeviceProvider) -> Vec<Listed> {
    let devices: Vec<gstreamer::Device> = provider
        .devices()
        .into_iter()
        .filter(|device| device.has_classes("Video/Source"))
        .collect();
    let described: Vec<Camera> = devices.iter().filter_map(described).collect();
    camera::listed(described)
        .into_iter()
        .filter_map(|camera| {
            let device = devices
                .iter()
                .find(|device| properties(device).get("node.name") == Some(&camera.key))?
                .clone();
            Some(Listed { camera, device })
        })
        .collect()
}

/// What the model knows of `device`.
fn described(device: &gstreamer::Device) -> Option<Camera> {
    let offers = device.caps().map_or_default(|caps| modes::offers(&caps));
    camera::described(&device.display_name(), &properties(device), &offers)
}

/// A device's properties that are text or numbers, as text.
fn properties(device: &gstreamer::Device) -> BTreeMap<String, String> {
    let Some(structure) = device.properties() else {
        return BTreeMap::new();
    };
    structure
        .iter()
        .filter_map(|(key, value)| {
            let text = value
                .get::<String>()
                .ok()
                .or_else(|| value.get::<i32>().ok().map(|number| number.to_string()))
                .or_else(|| value.get::<u64>().ok().map(|number| number.to_string()))?;
            Some((key.to_string(), text))
        })
        .collect()
}

/// The session's default microphone, named to the sound server as a
/// production with the app's icon.
///
/// # Errors
///
/// Where `GStreamer` has no `pulsesrc`: its plugin for the `PulseAudio`
/// protocol is missing.
pub fn microphone() -> Result<gstreamer::Element, glib::BoolError> {
    let properties = gstreamer::Structure::builder("properties")
        .field("media.role", "production")
        .field("application.icon_name", SCHEMA)
        .build();
    gstreamer::ElementFactory::make("pulsesrc")
        .name("microphone")
        .property("stream-properties", properties)
        .build()
}
