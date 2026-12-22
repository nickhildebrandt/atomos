// SPDX-License-Identifier: GPL-3.0-or-later

//! A device provider of the tests' own, in `PipeWire`'s place: it lists the
//! cameras a test plugs in, as `pipewiredeviceprovider` lists the remote's
//! -- each a device of the class `Video/Source` with the properties
//! `PipeWire` gives its nodes and the modes it offers -- says each one
//! plugged in or out on its bus, and keeps the descriptor the window hands
//! it, as `PipeWire`'s provider takes the portal's remote. A camera's
//! source is a live test pattern, or a source that fails.
//!
//! A device provider is one object per process, as `GStreamer` makes it,
//! and the tests of a target run in one process: [`plug`] replaces what
//! is plugged in for the next test.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use gstreamer::prelude::*;

/// The provider's factory.
pub(crate) const NAME: &str = "atomostestcameras";

/// What a camera's source sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sends {
    /// Raw pictures of a test pattern, in I420.
    Raw,
    /// Raw pictures of the pattern in `BGRx`, a format GTK takes from
    /// system memory as it is, as libcamera's software image processor
    /// sends.
    Bgrx,
    /// The pattern encoded as JPEG.
    Jpeg,
    /// The pattern encoded as JPEG, its first frame an error: its stream
    /// fails before a decoder sees a frame.
    JpegFailure,
    /// JPEG from a source that does not start: the pipeline fails to play,
    /// not for its decoder.
    JpegUnstartable,
    /// Five frames, then an error: its stream fails once it runs.
    Failure,
    /// Raw Bayer pictures, of which the model chooses no mode: it is never
    /// played.
    Bayer,
    /// Fifteen frames, then the end of its stream, as a node that is gone.
    Ending,
    /// Raw pictures from a source that is not `pipewiresrc`: it takes no
    /// `client-name`.
    Foreign,
}

/// A camera a test plugs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Plugged {
    /// Its `node.name`.
    pub name: &'static str,
    /// Its `node.description`.
    pub description: &'static str,
    /// Its `api.libcamera.location`, where it has one.
    pub location: Option<&'static str>,
    /// Its `api.libcamera.rotation`, where it has one.
    pub rotation: Option<&'static str>,
    /// What its source sends.
    pub sends: Sends,
}

impl Plugged {
    /// A camera of `name` and `description`, of no known location, upright,
    /// sending raw pictures.
    pub(crate) const fn camera(name: &'static str, description: &'static str) -> Self {
        Self {
            name,
            description,
            location: None,
            rotation: None,
            sends: Sends::Raw,
        }
    }
}

/// What is plugged in.
static PLUGGED: Mutex<Vec<Plugged>> = Mutex::new(Vec::new());

/// Whether the provider refuses to start, as one that reaches no
/// `PipeWire` does.
static REFUSING: AtomicBool = AtomicBool::new(false);

/// The descriptor the window handed the provider, -1 for none.
static DESCRIPTOR: AtomicI32 = AtomicI32::new(-1);

/// The `client-name` the window gave a camera's source last, as
/// `pipewiresrc` takes it.
static CLIENT: Mutex<String> = Mutex::new(String::new());

/// The pad of the camera's source made last.
static SOURCE: Mutex<Option<gstreamer::Pad>> = Mutex::new(None);

/// How many cameras' sources were made, in the process.
static MADE: AtomicUsize = AtomicUsize::new(0);

/// Whether the cameras' sources made now hold their streams back from the
/// start ([`holding`]).
static HOLDING: AtomicBool = AtomicBool::new(false);

/// The streams held back from their start, until [`Holding`] ends.
static HELD_BACK: Mutex<Vec<Held>> = Mutex::new(Vec::new());

/// A camera's stream held back: no frame passes its source while it lives.
pub(crate) struct Held {
    /// The source's pad.
    pad: gstreamer::Pad,
    /// The probe that holds it.
    probe: Option<gstreamer::PadProbeId>,
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(probe) = self.probe.take() {
            self.pad.remove_probe(probe);
        }
    }
}

/// Holds back the stream of the camera's source made last, once a frame
/// waits at its pad: no frame is on its way behind it then.
pub(crate) fn held() -> Held {
    let pad = SOURCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| panic!("a camera's source is made"));
    let (waiting, waits) = std::sync::mpsc::sync_channel(1);
    let probe = pad.add_probe(
        gstreamer::PadProbeType::BLOCK | gstreamer::PadProbeType::BUFFER,
        move |_, _| {
            let _ = waiting.try_send(());
            gstreamer::PadProbeReturn::Ok
        },
    );
    waits
        .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
        .unwrap_or_else(|error| {
            panic!(
                "no frame reached the source's pad: {}",
                atomos_error::said(&error)
            )
        });
    Held { pad, probe }
}

/// Holds back the stream of every camera's source made while it lives,
/// from the start: no frame passes the source until it ends.
pub(crate) struct Holding;

impl Drop for Holding {
    fn drop(&mut self) {
        HOLDING.store(false, Ordering::SeqCst);
        HELD_BACK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

/// Holds back, from the start, the streams of the cameras' sources made
/// while the result lives.
pub(crate) fn holding() -> Holding {
    HOLDING.store(true, Ordering::SeqCst);
    Holding
}

/// How many cameras' sources were made, in the process: a camera played
/// again makes one more.
pub(crate) fn made() -> usize {
    MADE.load(Ordering::SeqCst)
}

/// The `client-name` the window gave a camera's source last.
pub(crate) fn client() -> String {
    CLIENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Makes the provider refuse to start, or start again.
pub(crate) fn refuse(refusing: bool) {
    REFUSING.store(refusing, Ordering::SeqCst);
}

/// Watches the provider's bus, as a window does: a bus takes one watch,
/// so that no other window can follow the cameras while it is held.
pub(crate) fn watched() -> gstreamer::bus::BusWatchGuard {
    registered();
    gstreamer::DeviceProviderFactory::by_name(NAME)
        .unwrap_or_else(|| panic!("the tests' provider is registered"))
        .bus()
        .add_watch_local(|_, _| glib::ControlFlow::Continue)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Whether the provider is started.
pub(crate) fn is_started() -> bool {
    registered();
    gstreamer::DeviceProviderFactory::by_name(NAME).is_some_and(|provider| provider.is_started())
}

/// The descriptor the window handed the provider last; -1 for none.
pub(crate) fn descriptor() -> i32 {
    DESCRIPTOR.load(Ordering::SeqCst)
}

/// Registers the provider, once a process, `GStreamer` started.
pub(crate) fn registered() {
    gstreamer::init().unwrap_or_else(|error| panic!("GStreamer: {}", atomos_error::said(&error)));
    if gstreamer::DeviceProviderFactory::find(NAME).is_none() {
        gstreamer::DeviceProvider::register(
            None,
            NAME,
            gstreamer::Rank::NONE,
            Provider::static_type(),
        )
        .unwrap_or_else(|error| panic!("the tests' provider: {}", atomos_error::said(&error)));
    }
}

/// Plugs in `cameras` in place of what was: said on the provider's bus
/// where it is started. The provider is stopped first where `restart`, so
/// that the next window starts it anew.
pub(crate) fn plug(cameras: &[Plugged]) {
    registered();
    *PLUGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = cameras.to_vec();
    let provider = gstreamer::DeviceProviderFactory::by_name(NAME)
        .unwrap_or_else(|| panic!("the tests' provider is registered"));
    if provider.is_started() {
        for device in provider.devices() {
            provider.device_remove(&device);
        }
        for device in devices() {
            provider.device_add(&device);
        }
    }
}

/// Stops the provider, so that the next window starts it with its own
/// descriptor.
pub(crate) fn stopped() {
    registered();
    let provider = gstreamer::DeviceProviderFactory::by_name(NAME)
        .unwrap_or_else(|| panic!("the tests' provider is registered"));
    while provider.is_started() {
        provider.stop();
    }
    DESCRIPTOR.store(-1, Ordering::SeqCst);
}

/// The devices of what is plugged in.
fn devices() -> Vec<gstreamer::Device> {
    let plugged = PLUGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    plugged.iter().map(device).collect()
}

/// The device of `plugged`, as `PipeWire`'s provider makes one.
fn device(plugged: &Plugged) -> gstreamer::Device {
    let mut properties = gstreamer::Structure::builder("pipewire-proplist")
        .field("node.name", plugged.name)
        .field("node.description", plugged.description)
        .field("object.serial", 42_i32)
        .field("object.id", 7_u64)
        .build();
    if let Some(location) = plugged.location {
        properties.set("api.libcamera.location", location);
    }
    if let Some(rotation) = plugged.rotation {
        properties.set("api.libcamera.rotation", rotation);
    }
    let caps = match plugged.sends {
        Sends::Bayer => gstreamer::Caps::builder("video/x-bayer")
            .field("format", "bggr")
            .field("width", 640)
            .field("height", 480)
            .field("framerate", gstreamer::Fraction::new(30, 1))
            .build(),
        Sends::Bgrx => gstreamer::Caps::builder("video/x-raw")
            .field("format", "BGRx")
            .field("width", 640)
            .field("height", 480)
            .field("framerate", gstreamer::Fraction::new(30, 1))
            .build(),
        Sends::Jpeg | Sends::JpegFailure | Sends::JpegUnstartable => {
            gstreamer::Caps::builder("image/jpeg")
                .field("width", 640)
                .field("height", 480)
                .field("framerate", gstreamer::Fraction::new(30, 1))
                .build()
        }
        Sends::Raw | Sends::Failure | Sends::Ending | Sends::Foreign => {
            let mut caps = gstreamer::Caps::builder("video/x-raw")
                .field("format", "I420")
                .field("width", 640)
                .field("height", 480)
                .field("framerate", gstreamer::Fraction::new(30, 1))
                .build();
            caps.merge(
                gstreamer::Caps::builder("video/x-raw")
                    .field("format", "I420")
                    .field("width", 320)
                    .field("height", 240)
                    .field("framerate", gstreamer::Fraction::new(30, 1))
                    .build(),
            );
            caps
        }
    };
    // A node without a name, as no PipeWire node is, has no properties.
    let properties = (!plugged.name.is_empty()).then_some(properties);
    glib::Object::builder::<Camera>()
        .property("display-name", plugged.description)
        .property("device-class", "Video/Source")
        .property("caps", caps)
        .property("properties", properties)
        .property(
            "sends",
            match plugged.sends {
                Sends::Raw | Sends::Bgrx | Sends::Bayer => "raw",
                Sends::Jpeg => "jpeg",
                Sends::JpegFailure => "jpeg-failure",
                Sends::JpegUnstartable => "jpeg-unstartable",
                Sends::Failure => "failure",
                Sends::Ending => "ending",
                Sends::Foreign => "foreign",
            },
        )
        .build()
        .upcast()
}

/// The source of a camera that sends `sends`.
fn source(sends: &str) -> Result<gstreamer::Element, glib::BoolError> {
    MADE.fetch_add(1, Ordering::SeqCst);
    if sends == "foreign" {
        return super::bin("videotestsrc is-live=true pattern=colors");
    }
    let description = match sends {
        "jpeg" => "videotestsrc is-live=true pattern=colors ! jpegenc",
        "jpeg-unstartable" => "filesrc location=/atomos-tests-no-such-camera",
        "jpeg-failure" => {
            "videotestsrc is-live=true pattern=colors ! jpegenc ! identity error-after=1"
        }
        "failure" => "videotestsrc is-live=true pattern=colors ! identity error-after=5",
        "ending" => "videotestsrc is-live=true pattern=colors num-buffers=15",
        _ => "videotestsrc is-live=true pattern=colors",
    };
    let inner = super::bin(description)?;
    let source: Source = glib::Object::new();
    source.add(&inner)?;
    let pad = inner
        .static_pad("src")
        .ok_or_else(|| glib::BoolError::new("the source has no pad", file!(), "source", line!()))?;
    let ghost = gstreamer::GhostPad::with_target(&pad)?;
    source.add_pad(&ghost)?;
    if HOLDING.load(Ordering::SeqCst) {
        let probe = ghost.add_probe(
            gstreamer::PadProbeType::BLOCK | gstreamer::PadProbeType::BUFFER,
            |_, _| gstreamer::PadProbeReturn::Ok,
        );
        HELD_BACK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Held {
                pad: ghost.clone().upcast(),
                probe,
            });
    }
    *SOURCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ghost.upcast());
    Ok(source.upcast())
}

glib::wrapper! {
    /// The provider.
    pub(crate) struct Provider(ObjectSubclass<imp::Provider>)
        @extends gstreamer::DeviceProvider, gstreamer::Object;
}

glib::wrapper! {
    /// A camera's source, with the `client-name` `pipewiresrc` has.
    pub(crate) struct Source(ObjectSubclass<imp::Source>)
        @extends gstreamer::Bin, gstreamer::Element, gstreamer::Object;
}

glib::wrapper! {
    /// One of its cameras.
    pub(crate) struct Camera(ObjectSubclass<imp::Camera>)
        @extends gstreamer::Device, gstreamer::Object;
}

mod imp {
    use std::sync::atomic::Ordering;
    use std::sync::{LazyLock, Mutex};

    use gstreamer::prelude::*;
    use gstreamer::subclass::prelude::*;

    /// The provider's subclass, with the `fd` property `PipeWire`'s has.
    #[derive(Debug, Default)]
    pub(crate) struct Provider;

    #[glib::object_subclass]
    impl ObjectSubclass for Provider {
        const NAME: &'static str = "AtomosTestCameras";
        type Type = super::Provider;
        type ParentType = gstreamer::DeviceProvider;
    }

    impl ObjectImpl for Provider {
        fn properties() -> &'static [glib::ParamSpec] {
            static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
                vec![
                    glib::ParamSpecInt::builder("fd")
                        .minimum(-1)
                        .default_value(-1)
                        .build(),
                ]
            });
            PROPERTIES.as_ref()
        }

        fn set_property(&self, _id: usize, value: &glib::Value, _spec: &glib::ParamSpec) {
            super::DESCRIPTOR.store(value.get::<i32>().unwrap_or(-1), Ordering::SeqCst);
        }

        fn property(&self, _id: usize, _spec: &glib::ParamSpec) -> glib::Value {
            super::DESCRIPTOR.load(Ordering::SeqCst).to_value()
        }
    }

    impl GstObjectImpl for Provider {}

    impl DeviceProviderImpl for Provider {
        fn metadata() -> Option<&'static gstreamer::subclass::DeviceProviderMetadata> {
            static METADATA: LazyLock<gstreamer::subclass::DeviceProviderMetadata> =
                LazyLock::new(|| {
                    gstreamer::subclass::DeviceProviderMetadata::new(
                        "atomos test cameras",
                        "Source/Video",
                        "The cameras a test plugs in",
                        "atomos",
                    )
                });
            Some(&METADATA)
        }

        fn probe(&self) -> Vec<gstreamer::Device> {
            super::devices()
        }

        /// Lists what is plugged in, as `PipeWire`'s provider lists the
        /// remote's nodes as it starts.
        fn start(&self) -> Result<(), gstreamer::LoggableError> {
            if super::REFUSING.load(Ordering::SeqCst) {
                return Err(gstreamer::loggable_error!(
                    gstreamer::CAT_RUST,
                    "no PipeWire answers"
                ));
            }
            for device in super::devices() {
                self.obj().device_add(&device);
            }
            Ok(())
        }
    }

    /// The source's subclass: a bin around the pattern that keeps its
    /// `client-name`.
    #[derive(Debug, Default)]
    pub(crate) struct Source;

    #[glib::object_subclass]
    impl ObjectSubclass for Source {
        const NAME: &'static str = "AtomosTestSource";
        type Type = super::Source;
        type ParentType = gstreamer::Bin;
    }

    impl ObjectImpl for Source {
        fn properties() -> &'static [glib::ParamSpec] {
            static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> =
                LazyLock::new(|| vec![glib::ParamSpecString::builder("client-name").build()]);
            PROPERTIES.as_ref()
        }

        fn set_property(&self, _id: usize, value: &glib::Value, _spec: &glib::ParamSpec) {
            *super::CLIENT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = value
                .get::<Option<String>>()
                .ok()
                .flatten()
                .unwrap_or_default();
        }

        fn property(&self, _id: usize, _spec: &glib::ParamSpec) -> glib::Value {
            super::client().to_value()
        }
    }

    impl GstObjectImpl for Source {}

    impl ElementImpl for Source {}

    impl BinImpl for Source {}

    /// The camera's subclass: what its source sends.
    #[derive(Debug, Default)]
    pub(crate) struct Camera {
        /// `raw`, `jpeg` or `failure`.
        sends: Mutex<String>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Camera {
        const NAME: &'static str = "AtomosTestCamera";
        type Type = super::Camera;
        type ParentType = gstreamer::Device;
    }

    impl ObjectImpl for Camera {
        fn properties() -> &'static [glib::ParamSpec] {
            static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
                vec![
                    glib::ParamSpecString::builder("sends")
                        .construct_only()
                        .build(),
                ]
            });
            PROPERTIES.as_ref()
        }

        fn set_property(&self, _id: usize, value: &glib::Value, _spec: &glib::ParamSpec) {
            *self
                .sends
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = value
                .get::<Option<String>>()
                .ok()
                .flatten()
                .unwrap_or_default();
        }

        fn property(&self, _id: usize, _spec: &glib::ParamSpec) -> glib::Value {
            self.sends
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .to_value()
        }
    }

    impl GstObjectImpl for Camera {}

    impl DeviceImpl for Camera {
        fn create_element(
            &self,
            name: Option<&str>,
        ) -> Result<gstreamer::Element, gstreamer::LoggableError> {
            let sends = self
                .sends
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let element = super::source(&sends).map_err(|error| {
                gstreamer::loggable_error!(gstreamer::CAT_RUST, "{}", atomos_error::said(&error))
            })?;
            if let Some(name) = name {
                element.set_property("name", name);
            }
            Ok(element)
        }
    }
}
