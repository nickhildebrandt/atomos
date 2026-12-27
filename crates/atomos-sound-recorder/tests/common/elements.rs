// SPDX-License-Identifier: GPL-3.0-or-later

//! The `GStreamer` elements the tests put where the session's microphone
//! and speakers are: a live test tone, which keeps the microphone each
//! capture asked for, and that a test keeps to speak on its pipeline's
//! bus, a sink that plays nothing in real time, the tests' own device
//! provider, a source that fails as it starts, and an element that cannot
//! be made.

use std::cell::RefCell;
use std::sync::Mutex;

use atomos_sound_recorder::devices::Devices;

use super::provider;

/// The test tone, silence and the tests' microphones.
pub(crate) const TONE: Devices = Devices {
    source: tone,
    sink: silence,
    provider: provider::NAME,
};

/// The microphones the tone was asked for, by name, none for the default,
/// in order: on whichever thread the capture is made, by every test of
/// the process.
static ASKED: Mutex<Vec<Option<String>>> = Mutex::new(Vec::new());

/// A live test tone, as a microphone sends: the one named `device`, which
/// it keeps.
pub(crate) fn tone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    ASKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(device.map(str::to_owned));
    gstreamer::ElementFactory::make("audiotestsrc")
        .property("is-live", true)
        .build()
}

/// The microphones the tone was asked for since the last call.
pub(crate) fn asked() -> Vec<Option<String>> {
    std::mem::take(
        &mut *ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// A sink that plays nothing, in real time.
pub(crate) fn silence() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("fakesink")
        .property("sync", true)
        .build()
}

/// An element `GStreamer` cannot make: no plugin has it.
pub(crate) fn missing() -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("atomos-no-such-element").build()
}

/// A source `GStreamer` cannot make, of any microphone.
pub(crate) fn no_source(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    missing()
}

/// A source that fails as it starts: a file that is not there.
pub(crate) fn unreadable(_: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    gstreamer::ElementFactory::make("filesrc")
        .property("location", "/nonexistent/atomos-sound-recorder")
        .build()
}

thread_local! {
    /// The source the last pipeline made of [`kept_tone`] on this thread.
    static KEPT: RefCell<Option<gstreamer::Element>> = const { RefCell::new(None) };
}

/// The live tone, kept where a test finds it.
pub(crate) fn kept_tone(device: Option<&str>) -> Result<gstreamer::Element, glib::BoolError> {
    let source = tone(device)?;
    KEPT.with(|kept| kept.replace(Some(source.clone())));
    Ok(source)
}

/// The source [`kept_tone`] made last on this thread.
pub(crate) fn kept() -> gstreamer::Element {
    last_kept().unwrap_or_else(|| panic!("no source yet"))
}

/// The source [`kept_tone`] made last on this thread, where it made one.
pub(crate) fn last_kept() -> Option<gstreamer::Element> {
    KEPT.with(|kept| kept.borrow().clone())
}

/// Posts `message` from the kept source to its pipeline's bus.
pub(crate) fn posted(message: impl FnOnce(&gstreamer::Element) -> gstreamer::Message) {
    use gstreamer::prelude::ElementExt;
    let source = kept();
    source
        .post_message(message(&source))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}
