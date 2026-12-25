// SPDX-License-Identifier: GPL-3.0-or-later

//! Where sound comes from and goes to: the elements a recording captures
//! with and a recording is played on, and the device provider the
//! microphones are listed by.
//!
//! The program captures through `pulsesrc` -- the protocol of the
//! `PulseAudio` sound server, which the `PipeWire` one serves too -- from
//! the session's default microphone, as upstream does, or from the source
//! the preferences chose by its name (the owner, 2026-12-20, overruling
//! the port's D6). It lists the sources by the same protocol's device
//! provider, `pulsedeviceprovider`, so that a name it lists is one
//! `pulsesrc` records from; and plays on `autoaudiosink`, as upstream's
//! `GstPlayer` did. Upstream told the sound server who it was through the
//! process's environment (`PULSE_PROP_media.role`, `src/application.ts`),
//! which a program setting its own environment cannot do safely once it
//! has threads; here the capture carries its role and icon as
//! `pulsesrc`'s own stream properties. A test hands the window a live test
//! tone, a sink that plays nothing and a device provider of its own
//! instead, and records, plays and lists through the same code.
//!
//! A capture outlives its sound server: when `pipewire-pulse` is
//! restarted, `pulsesrc` says a resource error ("Connection terminated")
//! and captures no more, while the person's systemd manager starts the
//! server again at once by its socket (measurement 0363). A capture's
//! source that has sent sound and says so is replaced in its pipeline by
//! one made anew of the same microphone, which connects to the server's
//! successor; one that never sent sound cannot capture, and is not.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gstreamer::prelude::*;

use crate::settings::SCHEMA;

/// Makes one element.
pub type Maker = fn() -> Result<gstreamer::Element, glib::BoolError>;

/// Makes the element that captures from the source of a name, or from the
/// session's default where it is given none.
pub type SourceMaker = fn(Option<&str>) -> Result<gstreamer::Element, glib::BoolError>;

/// The elements a window records from and plays on, and the provider of
/// the sources it may record from.
#[derive(Debug, Clone, Copy)]
pub struct Devices {
    /// Makes the source a recording captures.
    pub source: SourceMaker,
    /// Makes the sink a recording plays on.
    pub sink: Maker,
    /// The factory of the device provider that lists the sources.
    pub provider: &'static str,
}

/// The session's own: its microphones and speakers.
pub const SESSION: Devices = Devices {
    source: microphone,
    sink: speakers,
    provider: "pulsedeviceprovider",
};

impl Default for Devices {
    /// The session's own.
    fn default() -> Self {
        SESSION
    }
}

/// The microphone named `device` by the sound server, or the session's
/// default one where none is named, which the capture follows wherever
/// the session moves it; named to the sound server as a recording program
/// with the app's icon.
///
/// # Errors
///
/// Where `GStreamer` has no `pulsesrc`: its plugin for the `PulseAudio` protocol is missing.
pub fn microphone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    let properties = gstreamer::Structure::builder("properties")
        .field("media.role", "production")
        .field("application.icon_name", SCHEMA)
        .build();
    gstreamer::ElementFactory::make("pulsesrc")
        .name("source")
        .property("stream-properties", properties)
        .property("device", device)
        .build()
}

/// The session's default speakers.
///
/// # Errors
///
/// Where `GStreamer` has no `autoaudiosink`.
pub fn speakers() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("autoaudiosink")
        .name("sink")
        .build()
}

/// The source a pipeline captures from: its element, made of a microphone,
/// and whether sound has left it.
#[derive(Debug)]
pub(crate) struct Source {
    /// The element.
    element: gstreamer::Element,
    /// Whether a buffer has left the element: set on its streaming thread,
    /// by a probe on its pad that goes with the first.
    sounded: Arc<AtomicBool>,
    /// What made the element.
    maker: SourceMaker,
    /// The microphone it captures: none for the default.
    device: Option<String>,
}

impl Source {
    /// The source `maker` makes of the microphone `device`, the default
    /// where it is none.
    ///
    /// # Errors
    ///
    /// Where `maker` cannot make it.
    pub(crate) fn made(maker: SourceMaker, device: Option<&str>) -> Result<Self, glib::BoolError> {
        let element = maker(device)?;
        let sounded = Arc::new(AtomicBool::new(false));
        // An element without a source pad of its own never says it sent
        // sound, and so is never replaced.
        if let Some(pad) = element.static_pad("src") {
            let probed = Arc::clone(&sounded);
            // The probe goes with the first buffer, or with the pad.
            let _ = pad.add_probe(
                gstreamer::PadProbeType::BUFFER | gstreamer::PadProbeType::BUFFER_LIST,
                move |_, _| {
                    probed.store(true, Ordering::Release);
                    gstreamer::PadProbeReturn::Remove
                },
            );
        }
        Ok(Self {
            element,
            sounded,
            maker,
            device: device.map(str::to_owned),
        })
    }

    /// The element.
    pub(crate) const fn element(&self) -> &gstreamer::Element {
        &self.element
    }

    /// Whether the error `failure` is the word of this source, or of a
    /// part of it, that it lost its sound server after it sent sound: a
    /// resource error, as `pulsesrc` says the server's end. Another kind of
    /// error is no lost connection, and one before any sound a source that
    /// cannot capture.
    pub(crate) fn lost(&self, failure: &gstreamer::message::Error) -> bool {
        self.sounded.load(Ordering::Acquire)
            && failure.error().is::<gstreamer::ResourceError>()
            && failure.src().is_some_and(|source| {
                source == self.element.upcast_ref::<gstreamer::Object>()
                    || source.has_as_ancestor(&self.element)
            })
    }

    /// A source made anew of the same microphone by the same maker, which
    /// has sent no sound yet.
    ///
    /// # Errors
    ///
    /// Where the maker cannot make it.
    pub(crate) fn anew(&self) -> Result<Self, glib::BoolError> {
        Self::made(self.maker, self.device.as_deref())
    }

    /// Replaces this source in `pipeline` by `successor`: this one stopped
    /// and taken out, the successor linked to the element this one fed and
    /// set to the pipeline's state. This one is stopped first, so that it
    /// pushes nothing into a pad no longer linked, which would end the
    /// stream.
    ///
    /// # Errors
    ///
    /// Where this source fed nothing, or the successor cannot be added,
    /// linked or started: then the pipeline captures from nothing.
    pub(crate) fn replace(
        &mut self,
        successor: Self,
        pipeline: &gstreamer::Pipeline,
    ) -> Result<(), glib::BoolError> {
        let next = self
            .element
            .static_pad("src")
            .and_then(|pad| pad.peer())
            .and_then(|pad| pad.parent_element())
            .ok_or_else(|| {
                glib::BoolError::new("the source fed no element", file!(), "replace", line!())
            })?;
        // A source that would not stop goes all the same: it is unlinked.
        let _ = self.element.set_state(gstreamer::State::Null);
        pipeline.remove(&self.element)?;
        *self = successor;
        pipeline.add(&self.element)?;
        self.element.link(&next)?;
        self.element.sync_state_with_parent()
    }
}

/// Times `pipeline`, which captures from a [`Source`], by the system's
/// clock, where it would choose its source's -- `pulsesrc` gives one: a
/// source replaced takes its clock with it, and the pipeline would need a
/// pause to choose another. The source's timestamps follow the system's
/// clock; its sound is unchanged.
pub(crate) fn timed(pipeline: &gstreamer::Pipeline) {
    pipeline.use_clock(Some(&gstreamer::SystemClock::obtain()));
}

/// Whether `message` comes from an element no longer in `pipeline`: a
/// source replaced, whose words still queued on the bus are past: a source
/// may say its loss more than once before it is stopped.
pub(crate) fn left(pipeline: &gstreamer::Pipeline, message: &gstreamer::MessageRef) -> bool {
    message
        .src()
        .is_some_and(|source| !source.has_as_ancestor(pipeline))
}

#[cfg(test)]
mod tests {
    use gstreamer::prelude::*;

    use super::Source;

    /// A source of `fakesrc`, of any microphone.
    fn fake(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
        gstreamer::ElementFactory::make("fakesrc").build()
    }

    #[test]
    fn a_source_that_feeds_no_element_is_kept_and_its_successor_refused() {
        atomos_gstreamer::start();
        atomos_gstreamer::started().expect("GStreamer");
        let pipeline = gstreamer::Pipeline::new();
        let mut source = Source::made(fake, None).expect("the source");
        pipeline.add(source.element()).expect("added");
        let first = source.element().clone();
        let successor = Source::made(fake, None).expect("the successor");
        let refused = source
            .replace(successor, &pipeline)
            .expect_err("nothing to link the successor to");
        assert!(
            refused.message.contains("fed no element"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(source.element(), &first, "the source kept");
        assert!(first.has_as_ancestor(&pipeline), "and left in its pipeline");
    }
}
