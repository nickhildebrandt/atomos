// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder's subclass: its properties, its signals and the capture it
//! runs.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::LazyLock;

use glib::prelude::*;
use glib::subclass::Signal;
use glib::subclass::prelude::*;
use gstreamer::prelude::*;

use super::{Error, Kept, Status};
use crate::devices::Source;

/// A recording being captured.
#[derive(Debug)]
pub(super) struct Capture {
    /// The pipeline.
    pub(super) pipeline: gstreamer::Pipeline,
    /// Its source, replaced where its sound server went.
    pub(super) source: Source,
    /// The watch of its bus, removed as it is dropped.
    pub(super) _watch: Option<gstreamer::bus::BusWatchGuard>,
    /// The file it writes.
    pub(super) path: PathBuf,
    /// For an MP3, the bytes its encoder took, and the bytes of one sample
    /// of every channel: its Info frame says the samples.
    pub(super) counted: Option<super::Counted>,
    /// Its peaks so far.
    pub(super) peaks: Vec<f32>,
    /// Whether it was cancelled: kept marked discarded when it ends.
    pub(super) cancelled: bool,
    /// The bound on its end of stream, once it is stopped.
    pub(super) deadline: Option<glib::JoinHandle<()>>,
}

/// The recorder's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Recorder)]
pub struct Recorder {
    /// What the recorder is doing.
    #[property(get, builder(Status::Idle))]
    pub(super) status: Cell<Status>,
    /// How long the recording runs, in nanoseconds, its pauses not counted.
    #[property(get)]
    pub(super) duration: Cell<u64>,
    /// The capture, while one runs.
    pub(super) capture: RefCell<Option<Capture>>,
    /// The recording last kept, until the window takes it.
    pub(super) kept: RefCell<Option<Kept>>,
    /// The failure last met, until the window takes it.
    pub(super) failure: RefCell<Option<Error>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Recorder {
    const NAME: &'static str = "AtomosSoundRecorderRecorder";
    type Type = super::Recorder;
}

#[glib::derived_properties]
impl ObjectImpl for Recorder {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // A new peak, 0 to 1, every tenth of a second.
                Signal::builder("peak")
                    .param_types([f32::static_type()])
                    .build(),
                // A recording was kept: `take_kept` has it.
                Signal::builder("kept").build(),
                // A recording failed: `take_failure` has why.
                Signal::builder("failed").build(),
            ]
        });
        SIGNALS.as_ref()
    }

    /// Stops a capture still running when the recorder goes, so that its
    /// pipeline releases the microphone.
    fn dispose(&self) {
        if let Some(capture) = self.capture.take() {
            let _ = capture.pipeline.set_state(gstreamer::State::Null);
        }
    }
}
