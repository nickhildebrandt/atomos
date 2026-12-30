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
//!
//! Beside it, the microphones' provider, in the `PulseAudio` protocol's
//! place: each microphone [`connect`]ed a device of the class
//! `Audio/Source` with the `internal-name` that protocol's devices have,
//! a monitor of an output among them where a test says so; and the
//! speaker, a sink that counts the buffers the shutter's sound sends it.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::time::Instant;

use gstreamer::prelude::*;

/// The provider's factory.
pub(crate) const NAME: &str = "atomostestcameras";

/// The microphones' provider's factory.
pub(crate) const MICROPHONES: &str = "atomostestmicrophones";

/// A microphone a test connects: its name to the sound server, its
/// description, and whether it is a monitor of an output.
pub(crate) type Connected = (&'static str, &'static str, bool);

/// The microphones connected.
static CONNECTED: Mutex<Vec<Connected>> = Mutex::new(Vec::new());

/// The buffers the speaker was sent.
static SOUNDED: AtomicUsize = AtomicUsize::new(0);

/// Whether the cameras' sources wait in their start, and whether one waits
/// now.
static HELD: (Mutex<(bool, bool)>, std::sync::Condvar) =
    (Mutex::new((false, false)), std::sync::Condvar::new());

/// The longest a source waits in its start: shorter than a test's wait for
/// anything, so that a window whose main thread were held by the start
/// would see the wait over before it could look.
pub(crate) const HOLD: std::time::Duration = std::time::Duration::from_secs(10);

/// Makes the cameras' sources wait in their start, or lets them go.
pub(crate) fn hold_starts(holding: bool) {
    let (state, changed) = &HELD;
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .0 = holding;
    changed.notify_all();
}

/// Whether a camera's source waits in its start now.
pub(crate) fn start_waits() -> bool {
    HELD.0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .1
}

/// Waits, on the thread that starts a source, while the starts are held,
/// at most [`HOLD`].
fn waited() {
    let (state, changed) = &HELD;
    let mut held = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    held.1 = held.0;
    let (mut held, _) = changed
        .wait_timeout_while(held, HOLD, |held| held.0)
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    held.1 = false;
}

/// The microphones a video's sound was asked of, in order, each by its
/// name; `None` for the default.
static ASKED: Mutex<Vec<Option<String>>> = Mutex::new(Vec::new());

/// Keeps `name` as a microphone asked for.
pub(crate) fn ask(name: Option<&str>) {
    ASKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(name.map(str::to_owned));
}

/// The microphones asked for since this was asked last.
pub(crate) fn asked() -> Vec<Option<String>> {
    std::mem::take(
        &mut *ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// Connects `microphones` in place of those that were: said on the
/// provider's bus where it is started, as the sound server's provider says
/// a microphone plugged in or out.
pub(crate) fn connect(microphones: &[Connected]) {
    registered();
    *CONNECTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = microphones.to_vec();
    let provider = gstreamer::DeviceProviderFactory::by_name(MICROPHONES)
        .unwrap_or_else(|| panic!("the tests' microphones are registered"));
    if provider.is_started() {
        for device in provider.devices() {
            provider.device_remove(&device);
        }
        for device in microphone_devices() {
            provider.device_add(&device);
        }
    }
}

/// The speaker: a sink that counts every buffer it is sent, as fast as
/// they come.
pub(crate) fn speaker() -> Result<gstreamer::Element, glib::BoolError> {
    let sink = gstreamer::ElementFactory::make("fakesink")
        .property("signal-handoffs", true)
        .property("sync", false)
        .build()?;
    sink.connect("handoff", false, |_| {
        SOUNDED.fetch_add(1, Ordering::SeqCst);
        None
    });
    Ok(sink)
}

/// The buffers the speaker was sent so far.
pub(crate) fn sounded() -> usize {
    SOUNDED.load(Ordering::SeqCst)
}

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
    /// `client-name` and no `stream-properties`, and cannot say what its
    /// stream is.
    Foreign,
    /// Raw pictures of a QR code of a link (`tests/fixtures/codes/`).
    Link,
    /// Raw pictures of a QR code of a Wi-Fi network's text.
    Text,
    /// A source that refuses to play: the file it reads is not there.
    Refusing,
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

/// The `stream-properties` the window gave a camera's source last, as
/// `pipewiresrc` takes them; none before.
static STREAM: Mutex<Option<gstreamer::Structure>> = Mutex::new(None);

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
    /// When the last frame let pass left the source, where one was
    /// ([`held`]): it reaches the tee after that.
    left: Option<Instant>,
}

impl Held {
    /// When the last frame let pass before the hold left the source: the
    /// camera's frames stopped at the tee no sooner.
    pub(crate) fn last_frame_left(&self) -> Instant {
        self.left
            .unwrap_or_else(|| panic!("a stream held from its start let no frame pass"))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(probe) = self.probe.take() {
            self.pad.remove_probe(probe);
        }
    }
}

/// Holds back the stream of the camera's source made last, once a frame
/// waits at its pad: no frame is on its way behind it then. The frame
/// before it is let pass, and the instant it left the source kept
/// ([`Held::last_frame_left`]): taken on the source's own thread, it
/// bounds when the frames stopped however late a loaded machine runs
/// the test's thread.
pub(crate) fn held() -> Held {
    let pad = SOURCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| panic!("a camera's source is made"));
    let (waiting, waits) = std::sync::mpsc::sync_channel(1);
    let left = Mutex::new(None);
    let probe = pad.add_probe(
        gstreamer::PadProbeType::BLOCK | gstreamer::PadProbeType::BUFFER,
        move |_, _| {
            let mut left = left
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match *left {
                // The first frame passes, and the hold waits on the next.
                None => {
                    *left = Some(Instant::now());
                    gstreamer::PadProbeReturn::Pass
                }
                Some(passed) => {
                    let _ = waiting.try_send(passed);
                    gstreamer::PadProbeReturn::Ok
                }
            }
        },
    );
    let left = waits
        .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
        .unwrap_or_else(|error| {
            panic!(
                "no frame reached the source's pad: {}",
                atomos_error::said(&error)
            )
        });
    Held {
        pad,
        probe,
        left: Some(left),
    }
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

/// The state of the camera's source made last: its pad's element's.
pub(crate) fn source_state() -> gstreamer::State {
    made_source().current_state()
}

/// The camera's source made last.
pub(crate) fn made_source() -> gstreamer::Element {
    SOURCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .and_then(gstreamer::Pad::parent_element)
        .unwrap_or_else(|| panic!("a camera's source is made"))
}

/// The `client-name` the window gave a camera's source last.
pub(crate) fn client() -> String {
    CLIENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The `stream-properties` the window gave a camera's source last.
pub(crate) fn stream() -> Option<gstreamer::Structure> {
    STREAM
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
    atomos_gstreamer::start();
    atomos_gstreamer::started()
        .unwrap_or_else(|error| panic!("GStreamer: {}", atomos_error::said(&error)));
    if gstreamer::DeviceProviderFactory::find(NAME).is_none() {
        gstreamer::DeviceProvider::register(
            None,
            NAME,
            gstreamer::Rank::NONE,
            Provider::static_type(),
        )
        .unwrap_or_else(|error| panic!("the tests' provider: {}", atomos_error::said(&error)));
    }
    if gstreamer::DeviceProviderFactory::find(MICROPHONES).is_none() {
        gstreamer::DeviceProvider::register(
            None,
            MICROPHONES,
            gstreamer::Rank::NONE,
            Microphones::static_type(),
        )
        .unwrap_or_else(|error| panic!("the tests' microphones: {}", atomos_error::said(&error)));
    }
}

/// The devices of the microphones connected, as the `PulseAudio`
/// protocol's provider makes them, with the output it lists beside them:
/// a sink, no microphone.
fn microphone_devices() -> Vec<gstreamer::Device> {
    let connected = CONNECTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let output = glib::Object::builder::<Microphone>()
        .property("display-name", "Speakers")
        .property("device-class", "Audio/Sink")
        .property("internal-name", "speakers")
        .build()
        .upcast();
    connected
        .into_iter()
        .map(|(name, description, monitor)| {
            let properties = gstreamer::Structure::builder("pulse-proplist")
                .field("device.class", if monitor { "monitor" } else { "sound" })
                .build();
            glib::Object::builder::<Microphone>()
                .property("display-name", description)
                .property("device-class", "Audio/Source")
                .property("properties", properties)
                .property("internal-name", name)
                .build()
                .upcast()
        })
        .chain(std::iter::once(output))
        .collect()
}

/// Plugs in `cameras` in place of what was: said on the provider's bus
/// where it is started. The provider is stopped first where `restart`, so
/// that the next window starts it anew.
pub(crate) fn plug(cameras: &[Plugged]) {
    registered();
    // What an earlier test's sources were given is no answer to this one's.
    CLIENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    *STREAM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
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
        Sends::Raw
        | Sends::Failure
        | Sends::Ending
        | Sends::Foreign
        | Sends::Link
        | Sends::Text
        | Sends::Refusing => {
            let mut caps = gstreamer::Caps::builder("video/x-raw")
                .field("format", "I420")
                .field("width", 640)
                .field("height", 480)
                .field("framerate", gstreamer::Fraction::new(30, 1))
                .build();
            caps.merge(
                gstreamer::Caps::builder("video/x-raw")
                    .field("format", "I420")
                    .field("width", 640)
                    .field("height", 480)
                    .field("framerate", gstreamer::Fraction::new(15, 1))
                    .build(),
            );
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
                Sends::Link => "link",
                Sends::Text => "text",
                Sends::Refusing => "refusing",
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
    let code;
    let description = match sends {
        "link" | "text" => {
            code = format!(
                "filesrc location={}/tests/fixtures/codes/{sends}.png ! pngdec ! videoconvert \
                 ! videoscale add-borders=true ! video/x-raw,format=I420,width=640,height=480 \
                 ! imagefreeze is-live=true ! capsfilter caps=video/x-raw,framerate=30/1",
                env!("CARGO_MANIFEST_DIR")
            );
            code.as_str()
        }
        "jpeg" => "videotestsrc is-live=true pattern=colors ! jpegenc",
        "jpeg-unstartable" => "filesrc location=/atomos-tests-no-such-camera",
        "jpeg-failure" => {
            "videotestsrc is-live=true pattern=colors ! jpegenc ! identity error-after=1"
        }
        "failure" => "videotestsrc is-live=true pattern=colors ! identity error-after=5",
        "ending" => "videotestsrc is-live=true pattern=colors num-buffers=15",
        "refusing" => "filesrc location=/nonexistent/atomos-camera-test",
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
                left: None,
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
    /// A camera's source, with the `client-name` and the
    /// `stream-properties` `pipewiresrc` has.
    pub(crate) struct Source(ObjectSubclass<imp::Source>)
        @extends gstreamer::Bin, gstreamer::Element, gstreamer::Object;
}

glib::wrapper! {
    /// One of its cameras.
    pub(crate) struct Camera(ObjectSubclass<imp::Camera>)
        @extends gstreamer::Device, gstreamer::Object;
}

glib::wrapper! {
    /// The microphones' provider.
    pub(crate) struct Microphones(ObjectSubclass<imp::Microphones>)
        @extends gstreamer::DeviceProvider, gstreamer::Object;
}

glib::wrapper! {
    /// One of its microphones, with the `internal-name` the `PulseAudio`
    /// protocol's devices have.
    pub(crate) struct Microphone(ObjectSubclass<imp::Microphone>)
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
    /// `client-name` and its `stream-properties`.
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
            static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
                vec![
                    glib::ParamSpecString::builder("client-name").build(),
                    glib::ParamSpecBoxed::builder::<gstreamer::Structure>("stream-properties")
                        .build(),
                ]
            });
            PROPERTIES.as_ref()
        }

        fn set_property(&self, _id: usize, value: &glib::Value, spec: &glib::ParamSpec) {
            if spec.name() == "stream-properties" {
                *super::STREAM
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    value.get::<Option<gstreamer::Structure>>().ok().flatten();
                return;
            }
            *super::CLIENT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = value
                .get::<Option<String>>()
                .ok()
                .flatten()
                .unwrap_or_default();
        }

        fn property(&self, _id: usize, spec: &glib::ParamSpec) -> glib::Value {
            if spec.name() == "stream-properties" {
                return super::stream().to_value();
            }
            super::client().to_value()
        }
    }

    impl GstObjectImpl for Source {}

    impl ElementImpl for Source {
        /// Waits in its change from ready to paused while the tests hold
        /// the cameras' starts, as `pipewiresrc` waits there for the
        /// session manager to link it: at most [`super::HOLD`].
        fn change_state(
            &self,
            transition: gstreamer::StateChange,
        ) -> Result<gstreamer::StateChangeSuccess, gstreamer::StateChangeError> {
            if transition == gstreamer::StateChange::ReadyToPaused {
                super::waited();
            }
            self.parent_change_state(transition)
        }
    }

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

    /// The microphones' provider's subclass: it probes what is connected.
    #[derive(Debug, Default)]
    pub(crate) struct Microphones;

    #[glib::object_subclass]
    impl ObjectSubclass for Microphones {
        const NAME: &'static str = "AtomosTestMicrophones";
        type Type = super::Microphones;
        type ParentType = gstreamer::DeviceProvider;
    }

    impl ObjectImpl for Microphones {}

    impl GstObjectImpl for Microphones {}

    impl DeviceProviderImpl for Microphones {
        fn metadata() -> Option<&'static gstreamer::subclass::DeviceProviderMetadata> {
            static METADATA: LazyLock<gstreamer::subclass::DeviceProviderMetadata> =
                LazyLock::new(|| {
                    gstreamer::subclass::DeviceProviderMetadata::new(
                        "atomos test microphones",
                        "Source/Audio",
                        "The microphones a test connects",
                        "atomos",
                    )
                });
            Some(&METADATA)
        }

        fn probe(&self) -> Vec<gstreamer::Device> {
            super::microphone_devices()
        }

        /// Lists what is connected, as the sound server's provider lists
        /// the session's sources as it starts. `GStreamer` forgets them as
        /// it stops the provider.
        fn start(&self) -> Result<(), gstreamer::LoggableError> {
            for device in super::microphone_devices() {
                self.obj().device_add(&device);
            }
            Ok(())
        }
    }

    /// The microphone's subclass: its name to the sound server.
    #[derive(Debug, Default)]
    pub(crate) struct Microphone {
        /// Its `internal-name`.
        name: Mutex<String>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Microphone {
        const NAME: &'static str = "AtomosTestMicrophone";
        type Type = super::Microphone;
        type ParentType = gstreamer::Device;
    }

    impl ObjectImpl for Microphone {
        fn properties() -> &'static [glib::ParamSpec] {
            static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
                vec![
                    glib::ParamSpecString::builder("internal-name")
                        .construct_only()
                        .build(),
                ]
            });
            PROPERTIES.as_ref()
        }

        fn set_property(&self, _id: usize, value: &glib::Value, _spec: &glib::ParamSpec) {
            *self
                .name
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = value
                .get::<Option<String>>()
                .ok()
                .flatten()
                .unwrap_or_default();
        }

        fn property(&self, _id: usize, _spec: &glib::ParamSpec) -> glib::Value {
            self.name
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .to_value()
        }
    }

    impl GstObjectImpl for Microphone {}

    impl DeviceImpl for Microphone {}
}
