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
//! The camera's stream says what it is ([`declared`]): its client named by
//! the app, and the stream a video ([`MEDIA_TYPE`]), captured
//! ([`MEDIA_CATEGORY`]), of a camera ([`MEDIA_ROLE`]) -- `PipeWire`'s
//! `media.type`, `media.category` and `media.role` (`PW_KEY_MEDIA_TYPE`,
//! `PW_KEY_MEDIA_CATEGORY`, `PW_KEY_MEDIA_ROLE`, in the values its keys'
//! documentation lists). The session manager links a stream by
//! them: `WirePlumber` 0.5 finds a stream with no target of its own the
//! default node of its `media.type`, and failed on the test laptop with
//! "target not found" for a stream that named none (2026-12-29, roadmap
//! M22.347); a policy tells a camera's stream from a screen's by its role.
//! A source that cannot say it is refused with a sentence, never played
//! unnamed. The one measurement that streams outside the Camera
//! (`tests/held_frame.rs`) declares its stream by the same function.
//!
//! Whether the camera's node comes from `PipeWire`'s V4L2 plugin -- a USB
//! camera -- or from `pipewire-libcamera` -- a sensor behind an image
//! signal processor, as many laptops since 2022 have -- is `PipeWire`'s
//! and the session manager's to decide; the program sees a node either
//! way, and reads its rotation and location where libcamera gives them.
//!
//! The sound of a video is the microphone the preferences chose, or the
//! session's default, reached by the `PulseAudio` protocol `PipeWire`
//! serves, as the Sound Recorder reaches it (decision 0111): the
//! microphone has no portal, and its source names itself to the sound
//! server with the app's icon. The microphones a person chooses among are
//! that protocol's sources, read and followed over the protocol by
//! `atomos-microphones`, the Sound Recorder's and the Camera's one reader,
//! each by its active port's name, monitors of an output left out. The
//! shutter's sound plays on the session's default output, as an event
//! sound. A test hands the window a provider of its own, a sound server of
//! its own, a test tone and a sink that plays nothing instead.

use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};

use atomos_camera_model::camera::{self, Camera};
use atomos_camera_model::path::{CONVERTERS, JPEG_DECODERS};
use atomos_encoding::unit::Unit;
use gstreamer::prelude::*;

use crate::modes;
use crate::settings::SCHEMA;

/// Makes the source of the microphone of a name, or of the session's
/// default where it is given none.
pub type MicrophoneMaker = fn(Option<&str>) -> Result<gstreamer::Element, glib::BoolError>;

/// Makes the sink a sound plays on.
pub type SpeakerMaker = fn() -> Result<gstreamer::Element, glib::BoolError>;

/// The providers of the cameras and the microphones a window records from,
/// where its sounds play, the decoders of a camera's JPEG frames, and the
/// converters of a format GTK does not take.
#[derive(Debug, Clone, Copy)]
pub struct Devices {
    /// The factory of the device provider that lists the cameras.
    pub provider: &'static str,
    /// Makes the source of a video's sound.
    pub microphone: MicrophoneMaker,
    /// Where the sound server whose sources are the microphones listens.
    pub microphones: fn() -> std::path::PathBuf,
    /// Makes the sink the shutter's sound plays on.
    pub speaker: SpeakerMaker,
    /// The decoders of a JPEG camera's frames by their factories, the
    /// first `GStreamer` has taken first.
    pub jpeg_decoders: &'static [(&'static str, Unit)],
    /// The converters of a format GTK takes neither as a DMA-BUF nor from
    /// system memory, each a chain of factories, the first that can taken
    /// first; the processor's `videoconvert` where none can.
    pub converters: &'static [(&'static [&'static str], Unit)],
}

/// The session's own: `PipeWire`'s cameras, the sound server's
/// microphones and its default output, and the graphics processor's
/// decoder of JPEG and converters before the processor's.
pub const SESSION: Devices = Devices {
    provider: "pipewiredeviceprovider",
    microphone,
    microphones: atomos_microphones::socket,
    speaker,
    jpeg_decoders: &JPEG_DECODERS,
    converters: &CONVERTERS,
};

impl Default for Devices {
    /// The session's own.
    fn default() -> Self {
        SESSION
    }
}

atomos_error::error! {
    /// Why the cameras could not be listed.
    #[derive(Debug)]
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
}

/// What a camera's stream is, as `PipeWire` types its media (`media.type`):
/// a video.
pub const MEDIA_TYPE: &str = "Video";

/// How a camera's stream takes its media (`media.category`): it captures.
pub const MEDIA_CATEGORY: &str = "Capture";

/// What a camera's stream is for (`media.role`): a camera's.
pub const MEDIA_ROLE: &str = "Camera";

atomos_error::error! {
    /// A camera's source that cannot say what its stream is: it lacks a
    /// property `pipewiresrc` has.
    #[error(
        "the camera's source, a {source_type}, takes no {property}, which PipeWire's source takes: its stream cannot say that it is a camera's video capture, by which PipeWire's session manager finds it the camera; the system's GStreamer plugin of PipeWire is to be mended, which nothing in the Camera can do"
    )]
    #[derive(Debug)]
    pub struct Undeclared {
        /// The source's type, as `GObject` names it.
        pub source_type: String,
        /// The property it lacks.
        pub property: &'static str,
    }
}

/// The properties a camera's stream carries to `PipeWire`: a video
/// ([`MEDIA_TYPE`]), captured ([`MEDIA_CATEGORY`]), of a camera
/// ([`MEDIA_ROLE`]), with the app's icon under `PipeWire`'s key,
/// `application.icon-name` (`PW_KEY_APP_ICON_NAME`).
#[must_use]
pub fn camera_stream() -> gstreamer::Structure {
    gstreamer::Structure::builder("properties")
        .field("media.type", MEDIA_TYPE)
        .field("media.category", MEDIA_CATEGORY)
        .field("media.role", MEDIA_ROLE)
        .field("application.icon-name", SCHEMA.word())
        .build()
}

/// `source`, a camera's, with its stream declared to `PipeWire`: its
/// client named by the app (`client-name`), and what it is
/// ([`camera_stream`], `stream-properties`). The Camera plays no camera's
/// source but one declared so, and neither does the measurement of a held
/// frame.
///
/// # Errors
///
/// [`Undeclared`] where `source` lacks either property, which
/// `pipewiresrc` takes: nothing of it is set then.
pub fn declared(source: &gstreamer::Element) -> Result<(), Undeclared> {
    let properties = [
        ("client-name", String::static_type()),
        ("stream-properties", gstreamer::Structure::static_type()),
    ];
    if let Some((property, _)) = properties
        .into_iter()
        .find(|(property, kind)| !source.has_property_with_type(property, *kind))
    {
        return Err(Undeclared {
            source_type: source.type_().name().to_owned(),
            property,
        });
    }
    source.set_property("client-name", SCHEMA.word());
    source.set_property("stream-properties", camera_stream());
    Ok(())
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

/// The microphone the sound server names `device`, or the session's
/// default where none is named, named to the sound server as a production
/// with the app's icon.
///
/// # Errors
///
/// Where `GStreamer` has no `pulsesrc`: its plugin for the `PulseAudio`
/// protocol is missing.
pub fn microphone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    let properties = gstreamer::Structure::builder("properties")
        .field("media.role", "production")
        .field("application.icon_name", SCHEMA.word())
        .build();
    gstreamer::ElementFactory::make("pulsesrc")
        .name("microphone")
        .property("stream-properties", properties)
        .property("device", device)
        .build()
}

/// The session's default output, named to the sound server as an event
/// sound with the app's icon: what the shutter sounds on.
///
/// # Errors
///
/// Where `GStreamer` has no `pulsesink`.
pub fn speaker() -> Result<gstreamer::Element, glib::BoolError> {
    let properties = gstreamer::Structure::builder("properties")
        .field("media.role", "event")
        .field("application.icon_name", SCHEMA.word())
        .build();
    gstreamer::ElementFactory::make("pulsesink")
        .name("speaker")
        .property("stream-properties", properties)
        .build()
}

#[cfg(test)]
mod tests {
    use gstreamer::prelude::*;

    use super::{SCHEMA, camera_stream, declared};

    /// An element of `factory`, `GStreamer` started.
    fn made(factory: &str) -> gstreamer::Element {
        atomos_gstreamer::start();
        if let Err(error) = atomos_gstreamer::started() {
            panic!("GStreamer does not start: {}", atomos_error::said(&error));
        }
        gstreamer::ElementFactory::make(factory)
            .build()
            .unwrap_or_else(|error| {
                panic!(
                    "{factory}, which ci/host-setup.sh installs: {}",
                    atomos_error::said(&error)
                )
            })
    }

    /// Verifies: R22.22. Technique: partition. Oracle: specification --
    /// `PipeWire`'s keys of a camera's stream. Escape: ESC-17.
    ///
    /// `PipeWire`'s source declared carries the app's name as its client's
    /// and its stream's four properties: a video, captured, of a camera,
    /// with the app's icon.
    #[test]
    fn pipewire_s_source_declared_says_it_is_a_camera_s_video_capture() {
        let source = made("pipewiresrc");
        if let Err(error) = declared(&source) {
            panic!("{}", atomos_error::said(&error));
        }
        assert_eq!(
            source.property::<Option<String>>("client-name").as_deref(),
            Some(SCHEMA.word())
        );
        let stream = source.property::<gstreamer::Structure>("stream-properties");
        assert_eq!(stream, camera_stream());
        let field = |name: &str| stream.get::<String>(name).ok();
        assert_eq!(
            [
                field("media.type"),
                field("media.category"),
                field("media.role"),
                field("application.icon-name"),
            ],
            [
                Some("Video".to_owned()),
                Some("Capture".to_owned()),
                Some("Camera".to_owned()),
                Some(SCHEMA.word().to_owned()),
            ]
        );
        assert_eq!(stream.n_fields(), 4, "{stream}");
    }

    /// Verifies: R22.22. Technique: fault-injection. Oracle: specification. Escape: ESC-17.
    ///
    /// A source that takes no `client-name` and no `stream-properties` --
    /// `GStreamer`'s test pattern -- is refused with the sentence that
    /// names the first it lacks and why the stream needs it, not played
    /// unnamed.
    #[test]
    fn a_source_that_cannot_say_what_its_stream_is_is_refused_with_a_sentence() {
        let source = made("videotestsrc");
        let refused = match declared(&source) {
            Ok(()) => panic!("a source with no stream-properties is declared"),
            Err(error) => error,
        };
        assert_eq!(refused.source_type, "GstVideoTestSrc");
        assert_eq!(refused.property, "client-name");
        assert_eq!(
            atomos_error::said(&refused),
            "the camera's source, a GstVideoTestSrc, takes no client-name, which PipeWire's \
             source takes: its stream cannot say that it is a camera's video capture, by which \
             PipeWire's session manager finds it the camera; the system's GStreamer plugin of \
             PipeWire is to be mended, which nothing in the Camera can do"
        );
    }
}
