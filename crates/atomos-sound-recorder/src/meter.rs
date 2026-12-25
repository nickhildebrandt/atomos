// SPDX-License-Identifier: GPL-3.0-or-later

//! The level of a microphone, while the preferences show it: `source !
//! level ! fakesink`, its peak each tenth of a second, so that a person
//! choosing a microphone sees that it hears them (new in the port; the
//! design's §5.3 placed a meter on the empty page, which this record moves:
//! a meter there would capture the whole time the window is open, showing
//! the session's microphone indicator, costing power, and switching a
//! Bluetooth headset to its call profile -- decision 0143).
//!
//! The meter captures only while it lives: it is made as the preferences
//! are shown and dropped as they are hidden, and its pipeline stops with
//! it. Nothing is written. Its source, losing its sound server after it
//! sent sound, is replaced as a recording's is ([`crate::devices`]), and
//! the level goes on.

use atomos_sound_recorder_model::peaks::amplitude;
use gstreamer::prelude::*;

use crate::devices::{self, Devices, Source};

/// Each measurement's span, in nanoseconds: a tenth of a second, as the
/// recorder's.
const INTERVAL: u64 = 100_000_000;

/// A microphone's level, measured while it lives.
#[derive(Debug)]
pub struct Meter {
    /// The pipeline.
    pipeline: gstreamer::Pipeline,
    /// The microphone it measures: none for the default.
    device: Option<String>,
    /// The watch of its bus, which ends with it.
    _watch: Option<gstreamer::bus::BusWatchGuard>,
}

impl Meter {
    /// Measures the microphone `device` of `devices` -- the default where
    /// it is none -- calling `heard` with each peak, 0 to 1.
    ///
    /// # Errors
    ///
    /// [`Error::Element`] where an element cannot be made or linked:
    /// `GStreamer` lacks a plugin; [`Error::Refused`] where the pipeline
    /// does not start: the sound server refuses.
    pub fn start(
        devices: Devices,
        device: Option<&str>,
        heard: impl Fn(f32) + 'static,
    ) -> Result<Self, Error> {
        let pipeline = gstreamer::Pipeline::new();
        devices::timed(&pipeline);
        let mut source = Source::made(devices.source, device)?;
        let level = gstreamer::ElementFactory::make("level")
            .property("interval", INTERVAL)
            .property("post-messages", true)
            .build()?;
        let sink = gstreamer::ElementFactory::make("fakesink")
            .property("sync", true)
            .build()?;
        pipeline.add_many([source.element(), &level, &sink])?;
        gstreamer::Element::link_many([source.element(), &level, &sink])?;
        // The watch goes with the meter, which holds the pipeline: held
        // weakly, it is there for each message.
        let measured = pipeline.downgrade();
        // Every pipeline has a bus, and a new one no watch.
        let watch = pipeline.bus().and_then(|bus| {
            bus.add_watch_local(move |_, message| {
                if let Some(peak) = peak(message) {
                    heard(peak);
                }
                if let Some(pipeline) = measured.upgrade() {
                    failed(&pipeline, &mut source, message);
                }
                glib::ControlFlow::Continue
            })
            .ok()
        });
        let meter = Self {
            pipeline,
            device: device.map(str::to_owned),
            _watch: watch,
        };
        meter.pipeline.set_state(gstreamer::State::Playing)?;
        Ok(meter)
    }

    /// The microphone it measures: none for the default.
    #[must_use]
    pub fn device(&self) -> Option<&str> {
        self.device.as_deref()
    }
}

/// Why a microphone's level cannot be measured.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `GStreamer` could not start.
    #[error("GStreamer could not start")]
    Started(#[source] glib::Error),
    /// The worker thread that started `GStreamer` panicked.
    #[error("the thread that started GStreamer panicked")]
    Panicked,
    /// An element could not be made or linked: a plugin is missing.
    #[error("the meter's pipeline could not be made")]
    Element(#[from] glib::BoolError),
    /// The pipeline did not start: the sound server refused.
    #[error("the meter's pipeline did not start")]
    Refused(#[from] gstreamer::StateChangeError),
}

impl Drop for Meter {
    /// Stops the capture.
    fn drop(&mut self) {
        let _ = self.pipeline.set_state(gstreamer::State::Null);
    }
}

/// What `pipeline`'s bus says of a failure in `message`, which the journal
/// hears: its `source`'s lost sound server, after it sent sound, replaces
/// the source by one made anew of the same microphone, once until that
/// one sends sound; the word of a source already replaced is past; any
/// other failure leaves the meter as it is.
fn failed(pipeline: &gstreamer::Pipeline, source: &mut Source, message: &gstreamer::Message) {
    let gstreamer::MessageView::Error(failure) = message.view() else {
        return;
    };
    if devices::left(pipeline, message) {
        return;
    }
    if !source.lost(message) {
        atomos_desktop_kit::journal::failed(
            atomos_journal::Priority::Warning,
            "a microphone's level cannot be measured",
            &failure.error(),
        );
        return;
    }
    atomos_desktop_kit::journal::failed(
        atomos_journal::Priority::Notice,
        "the level's sound server went, and it is measured on with its successor",
        &failure.error(),
    );
    if let Err(error) = source
        .anew()
        .and_then(|successor| source.replace(successor, pipeline))
    {
        atomos_desktop_kit::journal::failed(
            atomos_journal::Priority::Warning,
            "a microphone's level cannot be measured",
            &Error::Element(error),
        );
    }
}

/// The loudest channel's peak, 0 to 1, of a `level` element's `message`;
/// none for any other message.
fn peak(message: &gstreamer::Message) -> Option<f32> {
    let gstreamer::MessageView::Element(element) = message.view() else {
        return None;
    };
    let structure = element
        .structure()
        .filter(|found| found.has_name("level"))?;
    let peaks = structure.get::<glib::ValueArray>("peak").ok()?;
    Some(
        peaks
            .iter()
            .filter_map(|value| value.get::<f64>().ok())
            .map(amplitude)
            .fold(0.0, f32::max),
    )
}
