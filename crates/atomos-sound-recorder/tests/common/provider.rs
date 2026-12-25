// SPDX-License-Identifier: GPL-3.0-or-later

//! A device provider of the tests' own, in the sound server's place: it
//! lists the microphones a test plugs in, as `pulsedeviceprovider` lists
//! the session's -- each a device of the class `Audio/Source` with the
//! `internal-name` property and the properties the sound server gives --
//! and says each one plugged in or out on its bus, as the sound server's
//! does.
//!
//! A device provider is one object per process, as `GStreamer` makes it,
//! and the tests of a target run in one process: [`plug`] replaces what
//! is plugged in for the next test.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use gstreamer::prelude::*;

/// The provider's factory.
pub(crate) const NAME: &str = "atomostestmicrophones";

/// A microphone a test plugs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Plugged {
    /// The name the provider knows it by.
    pub name: &'static str,
    /// Its description.
    pub description: &'static str,
    /// Its `audio.channels`, a string as the sound server writes it.
    pub channels: Option<&'static str>,
    /// Its `audio.channels` as an integer, as another provider may write
    /// it, in place of the string.
    pub integer: Option<i32>,
    /// The channels of each structure of its caps, where it has no
    /// `audio.channels`; none for the generic caps of 1 to 32.
    pub caps: &'static [i32],
    /// Whether it is the default source.
    pub default: bool,
    /// Whether it is a monitor of an output.
    pub monitor: bool,
    /// Its class: `Audio/Source` for a microphone.
    pub class: &'static str,
}

impl Plugged {
    /// A microphone of `channels`, neither the default nor a monitor.
    pub(crate) const fn microphone(
        name: &'static str,
        description: &'static str,
        channels: &'static str,
    ) -> Self {
        Self {
            name,
            description,
            channels: Some(channels),
            integer: None,
            caps: &[],
            default: false,
            monitor: false,
            class: "Audio/Source",
        }
    }
}

/// What is plugged in.
static PLUGGED: Mutex<Vec<Plugged>> = Mutex::new(Vec::new());

/// Whether the provider refuses to start, as one with no sound server to
/// reach does.
static REFUSING: AtomicBool = AtomicBool::new(false);

/// How often the provider was asked to start, refused or not, in this
/// process.
static STARTS: AtomicUsize = AtomicUsize::new(0);

/// Makes the provider refuse to start, or start again.
pub(crate) fn refuse(refusing: bool) {
    REFUSING.store(refusing, Ordering::SeqCst);
}

/// How often the provider was asked to start so far, refused or not: each
/// start `GStreamer` makes of a provider not started, by any test of the
/// process.
pub(crate) fn starts() -> usize {
    STARTS.load(Ordering::SeqCst)
}

/// Whether the provider is started -- by a test before, whose
/// microphones let it go as their start comes back, which a loaded
/// machine may not have done yet.
pub(crate) fn started() -> bool {
    registered();
    gstreamer::DeviceProviderFactory::by_name(NAME).is_some_and(|provider| provider.is_started())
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
}

/// Plugs in `microphones` in place of what was: said on the provider's
/// bus where it is started.
pub(crate) fn plug(microphones: &[Plugged]) {
    registered();
    *PLUGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = microphones.to_vec();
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

/// The devices of what is plugged in.
fn devices() -> Vec<gstreamer::Device> {
    let plugged = PLUGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    plugged.iter().map(device).collect()
}

/// The device of `plugged`, as the sound server's provider makes one.
fn device(plugged: &Plugged) -> gstreamer::Device {
    let mut properties = gstreamer::Structure::builder("pulse-proplist")
        .field("is-default", plugged.default)
        .field(
            "device.class",
            if plugged.monitor { "monitor" } else { "sound" },
        )
        .build();
    if let Some(channels) = plugged.channels {
        properties.set("audio.channels", channels);
    }
    if let Some(channels) = plugged.integer {
        properties.set("audio.channels", channels);
    }
    let mut caps = gstreamer::Caps::new_empty();
    for &channels in plugged.caps {
        caps.merge(
            gstreamer::Caps::builder("audio/x-raw")
                .field("channels", channels)
                .build(),
        );
    }
    if plugged.caps.is_empty() {
        caps = gstreamer::Caps::builder("audio/x-raw")
            .field("channels", gstreamer::IntRange::new(1, 32))
            .build();
    }
    glib::Object::builder::<Microphone>()
        .property("display-name", plugged.description)
        .property("device-class", plugged.class)
        .property("caps", caps)
        .property("properties", properties)
        .property("internal-name", plugged.name)
        .build()
        .upcast()
}

glib::wrapper! {
    /// The provider.
    pub(crate) struct Provider(ObjectSubclass<imp::Provider>)
        @extends gstreamer::DeviceProvider, gstreamer::Object;
}

glib::wrapper! {
    /// One of its microphones.
    pub(crate) struct Microphone(ObjectSubclass<imp::Microphone>)
        @extends gstreamer::Device, gstreamer::Object;
}

mod imp {
    use std::sync::{LazyLock, Mutex};

    use gstreamer::prelude::*;
    use gstreamer::subclass::prelude::*;

    /// The provider's subclass.
    #[derive(Debug, Default)]
    pub(crate) struct Provider;

    #[glib::object_subclass]
    impl ObjectSubclass for Provider {
        const NAME: &'static str = "AtomosTestMicrophones";
        type Type = super::Provider;
        type ParentType = gstreamer::DeviceProvider;
    }

    impl ObjectImpl for Provider {}

    impl GstObjectImpl for Provider {}

    impl DeviceProviderImpl for Provider {
        fn metadata() -> Option<&'static gstreamer::subclass::DeviceProviderMetadata> {
            static METADATA: LazyLock<gstreamer::subclass::DeviceProviderMetadata> =
                LazyLock::new(|| {
                    gstreamer::subclass::DeviceProviderMetadata::new(
                        "atomos test microphones",
                        "Source/Audio",
                        "The microphones a test plugs in",
                        "atomos",
                    )
                });
            Some(&METADATA)
        }

        fn probe(&self) -> Vec<gstreamer::Device> {
            super::devices()
        }

        /// Lists what is plugged in, as the sound server's provider lists
        /// the session's sources as it starts. `GStreamer` forgets them as
        /// it stops the provider, under the provider's lock, which a
        /// `stop` of its own could not take again.
        fn start(&self) -> Result<(), gstreamer::LoggableError> {
            super::STARTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if super::REFUSING.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(gstreamer::loggable_error!(
                    gstreamer::CAT_RUST,
                    "no sound server answers"
                ));
            }
            for device in super::devices() {
                self.obj().device_add(&device);
            }
            Ok(())
        }
    }

    /// The microphone's subclass: the sound server's name of it, the
    /// `internal-name` property, as the sound server's devices have it.
    #[derive(Debug, Default)]
    pub(crate) struct Microphone {
        /// The name.
        internal_name: Mutex<String>,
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
                .internal_name
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = value
                .get::<Option<String>>()
                .ok()
                .flatten()
                .unwrap_or_default();
        }

        fn property(&self, _id: usize, _spec: &glib::ParamSpec) -> glib::Value {
            self.internal_name
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .to_value()
        }
    }

    impl GstObjectImpl for Microphone {}

    impl DeviceImpl for Microphone {}
}
