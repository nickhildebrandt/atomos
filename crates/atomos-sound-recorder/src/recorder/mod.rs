// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder: the view model of the recorder page, and the `GStreamer`
//! pipeline it records with (upstream's `Recorder`, `src/recorder.ts`).
//!
//! A recording is captured by `<source> ! audioconvert ! audio/x-raw !
//! level ! queue ! audiorate ! audioconvert ! audioresample !
//! audio/x-raw,channels=N ! <encoder> [! <muxer>] ! filesink`, an explicit
//! graph (decision 0296 point 6: no `encodebin`), made anew for each
//! recording, from the microphone the preferences chose, in their profile,
//! quality and channels, into a file named with its profile's extension
//! (the port's D3). The encoder and the muxer are the profile's, and the quality is the
//! encoder's settings ([`Profile::encoder`], [`Profile::muxer`]). Nothing
//! stands between the encoder and the file but the profile's muxer: FLAC's
//! encoder finishes its `STREAMINFO` by seeking back to the file's head,
//! which the parser and the tagger `encodebin` put behind it took for
//! their own, so that no FLAC recording said how long it was. Its status
//! follows the model's [`State`]; its `duration` and each new peak come
//! from the `level` element's messages -- a peak every tenth of a second,
//! and the time the measured interval ends -- where upstream polled the
//! pipeline's position every 100 ms with a timer and kept it in a property
//! that held 32 microseconds at most.
//!
//! Stopping sends the pipeline an end of stream and waits for it, so that
//! the encoder writes its last frames and the muxer finishes the container
//! (FLAC's length, MP3's header); upstream set the pipeline to `NULL` at
//! once (#76). A recording that ends with no peak at all -- stopped before
//! a sound arrived -- is not kept. A recording cancelled is kept as well,
//! marked discarded: the window deletes it once its toast's Undo is not
//! taken (the rulebook, R23.8), where upstream asked first and deleted at
//! once. Whatever fails is kept as the recorder's failure, which the
//! window takes and says, and the recorder returns to idle.

mod imp;

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::message::sound_recorder::{
    SOUND_RECORDER_RECORDING_WARNED, SOUND_RECORDER_STREAM_NOT_ENDED,
};
use atomos_sound_recorder_model::naming;
use atomos_sound_recorder_model::peaks::amplitude;
use atomos_sound_recorder_model::profile::{Channels, Profile, Quality, Value};
use atomos_sound_recorder_model::recorder::{Command, State};
use gio::prelude::*;
use glib::subclass::prelude::*;
use gstreamer::prelude::*;

use crate::devices::Devices;

/// How long a stopped recording may take to finish its file: far more than
/// an encoder takes to drain a tenth of a second, and a bound on a stream
/// that never ends.
pub const FINISHING: Duration = Duration::from_secs(5);

/// The recorder's status, as a property: the model's [`State`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosSoundRecorderRecorderStatus")]
pub enum Status {
    /// Nothing is recorded.
    #[default]
    Idle,
    /// A recording runs.
    Recording,
    /// A recording is paused.
    Paused,
    /// A recording is being finished.
    Finishing,
}

impl From<State> for Status {
    fn from(state: State) -> Self {
        match state {
            State::Idle => Self::Idle,
            State::Recording => Self::Recording,
            State::Paused => Self::Paused,
            State::Finishing => Self::Finishing,
        }
    }
}

impl From<Status> for State {
    fn from(status: Status) -> Self {
        match status {
            Status::Idle => Self::Idle,
            Status::Recording => Self::Recording,
            Status::Paused => Self::Paused,
            Status::Finishing => Self::Finishing,
        }
    }
}

atomos_error::error! {
    /// Why a recording failed: never by the recording's path, which is below
    /// the person's home, nor by `GStreamer`'s details, which name the file --
    /// a person's content, which no journal entry holds (CONTRIBUTING §12d).
    #[derive(Debug)]
    pub enum Error {
        /// `GStreamer` could not start.
        #[error("GStreamer could not start")]
        Started(#[source] glib::Error),
        /// The recordings directory could not be made.
        #[error("the recordings directory could not be made")]
        Directory {
            /// What the file system said.
            #[source]
            source: std::io::Error,
        },
        /// The recording's file could not be made.
        #[error("the recording's file could not be created")]
        File {
            /// What the file system said.
            #[source]
            source: std::io::Error,
        },
        /// Every name a new recording is offered is taken, or the translation
        /// of "Recording %d" makes none.
        #[error("no name is free for a new recording")]
        Unnamed,
        /// The thread that made the file panicked.
        #[error("the thread that made the recording's file panicked")]
        Panicked,
        /// An element could not be made: its plugin is missing.
        #[error("GStreamer could not make the element {element}")]
        Element {
            /// The element's factory.
            element: &'static str,
            /// What `GStreamer` said.
            #[source]
            source: glib::BoolError,
        },
        /// An encoder has no setting of the name and type the profile gives.
        #[error("the encoder {element} takes no setting {name} of the value {value:?}")]
        Setting {
            /// The encoder's factory.
            element: &'static str,
            /// The setting's name.
            name: &'static str,
            /// The value the profile gives it.
            value: Value,
        },
        /// The pipeline's elements could not be added or linked.
        #[error("the recording's pipeline could not be built")]
        Pipeline {
            /// What `GStreamer` said.
            #[from]
            source: glib::BoolError,
        },
        /// The pipeline refused to change its state.
        #[error("the recording's pipeline could not change its state")]
        State {
            /// What `GStreamer` said.
            #[source]
            source: gstreamer::StateChangeError,
        },
        /// The pipeline failed while it recorded.
        #[error("the recording's pipeline failed")]
        Stream {
            /// What `GStreamer` said.
            #[source]
            source: glib::Error,
        },
        /// A plugin the profile needs is missing.
        #[error("a GStreamer plugin is missing: {description}")]
        Plugin {
            /// What `GStreamer` says is missing.
            description: String,
        },
    }
}

/// A recording that was kept: its file and its peaks.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    /// The file.
    pub path: PathBuf,
    /// Its peaks, one each tenth of a second.
    pub peaks: Vec<f32>,
    /// Whether it was cancelled: to be deleted unless the deletion is
    /// undone.
    pub discarded: bool,
}

/// How a recording is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encoding {
    /// The container and codec.
    pub profile: Profile,
    /// The step of the encoder's settings.
    pub quality: Quality,
    /// The channels it keeps.
    pub channels: Channels,
}

glib::wrapper! {
    /// The recorder.
    pub struct Recorder(ObjectSubclass<imp::Recorder>);
}

impl Default for Recorder {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Recorder {
    /// An idle recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The model's state of the recorder.
    #[must_use]
    pub fn state(&self) -> State {
        self.status().into()
    }

    /// Whether `command` may be given now: its action is enabled.
    #[must_use]
    pub fn allows(&self, command: Command) -> bool {
        self.state().allows(command)
    }

    /// Starts a recording from `devices`' source -- the microphone named
    /// `device`, or the default one -- into `directory`, encoded as
    /// `encoding` says, named by the translated `template` ("Recording
    /// %d") with the first free number and the profile's extension. The
    /// file is made on a thread of its own, and the capture starts when it
    /// is there; a failure is the recorder's.
    pub fn start(
        &self,
        devices: Devices,
        device: Option<String>,
        directory: &Path,
        encoding: Encoding,
        template: &str,
    ) {
        if !self.go(Command::Start) {
            return;
        }
        self.imp().duration.set(0);
        self.notify_duration();
        let directory = directory.to_owned();
        let template = template.to_owned();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = recorder)]
            self,
            async move {
                let extension = encoding.profile.extension();
                let made =
                    gio::spawn_blocking(move || created(&directory, &template, extension)).await;
                match made {
                    Ok(Ok(path)) => recorder.capture(&devices, device.as_deref(), path, encoding),
                    Ok(Err(error)) => recorder.ended(Some(error)),
                    Err(_) => recorder.ended(Some(Error::Panicked)),
                }
            }
        ));
    }

    /// Pauses the recording.
    pub fn pause(&self) {
        if self.go(Command::Pause) {
            self.set_pipeline_state(gstreamer::State::Paused);
        }
    }

    /// Resumes the recording.
    pub fn resume(&self) {
        if self.go(Command::Resume) {
            self.set_pipeline_state(gstreamer::State::Playing);
        }
    }

    /// Stops the recording and keeps it, once its stream has ended.
    pub fn stop(&self) {
        self.end(Command::Stop);
    }

    /// Stops the recording, once its stream has ended, and keeps it
    /// marked discarded: the window deletes it unless the deletion is
    /// undone. One with no sound yet is deleted at once.
    pub fn cancel(&self) {
        self.end(Command::Cancel);
    }

    /// Calls `handler` with each new peak, 0 to 1.
    pub fn connect_peak<F: Fn(&Self, f32) + 'static>(&self, handler: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "peak",
            false,
            glib::closure_local!(move |recorder: &Self, peak: f32| handler(recorder, peak)),
        )
    }

    /// Calls `handler` when a recording was kept.
    pub fn connect_kept<F: Fn(&Self) + 'static>(&self, handler: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "kept",
            false,
            glib::closure_local!(move |recorder: &Self| handler(recorder)),
        )
    }

    /// Calls `handler` when a recording failed.
    pub fn connect_failed<F: Fn(&Self) + 'static>(&self, handler: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "failed",
            false,
            glib::closure_local!(move |recorder: &Self| handler(recorder)),
        )
    }

    /// The recording last kept, taken.
    #[must_use]
    pub fn take_kept(&self) -> Option<Kept> {
        self.imp().kept.take()
    }

    /// The failure last met, taken.
    #[must_use]
    pub fn take_failure(&self) -> Option<Error> {
        self.imp().failure.take()
    }

    /// Moves the status by `command`; whether the state allowed it.
    fn go(&self, command: Command) -> bool {
        match self.state().after(command) {
            Some(next) => {
                self.set_state(next);
                true
            }
            None => false,
        }
    }

    /// Sets the status to `state`, and says so.
    fn set_state(&self, state: State) {
        self.imp().status.set(state.into());
        self.notify_status();
    }

    /// Builds the pipeline that records into `path`, and starts it in the
    /// state the recorder reached while the file was made: recording,
    /// paused, or already stopped.
    fn capture(&self, devices: &Devices, device: Option<&str>, path: PathBuf, encoding: Encoding) {
        let pipeline = match pipeline(devices, device, &path, encoding) {
            Ok(pipeline) => pipeline,
            Err(error) => {
                remove(&path);
                self.ended(Some(error));
                return;
            }
        };
        // A pipeline always has its bus, and a new one no watch: without
        // either, no message would come, and a stop would end by its bound.
        let watch = pipeline.bus().and_then(|bus| {
            bus.add_watch_local(glib::clone!(
                #[weak(rename_to = recorder)]
                self,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move |_, message| {
                    recorder.received(message);
                    glib::ControlFlow::Continue
                }
            ))
            .ok()
        });
        let capture = imp::Capture {
            pipeline,
            _watch: watch,
            path,
            peaks: Vec::new(),
            cancelled: false,
            deadline: None,
        };
        // Stopped or cancelled while the file was being made: it ends as it
        // begins, with no peak.
        if self.state() == State::Finishing {
            self.finish(capture);
            return;
        }
        self.imp().capture.replace(Some(capture));
        if self.state() == State::Paused {
            self.set_pipeline_state(gstreamer::State::Paused);
        } else {
            self.set_pipeline_state(gstreamer::State::Playing);
        }
    }

    /// Sets the pipeline's state; a refusal is the recorder's failure.
    fn set_pipeline_state(&self, state: gstreamer::State) {
        let pipeline = self
            .imp()
            .capture
            .borrow()
            .as_ref()
            .map(|capture| capture.pipeline.clone());
        if let Some(pipeline) = pipeline
            && let Err(source) = pipeline.set_state(state)
        {
            self.ended(Some(Error::State { source }));
        }
    }

    /// Ends the recording by `command` -- stop or cancel -- once its stream
    /// has ended, within [`FINISHING`].
    fn end(&self, command: Command) {
        let paused = self.state() == State::Paused;
        if !self.go(command) {
            return;
        }
        let pipeline = {
            let mut capture = self.imp().capture.borrow_mut();
            let Some(capture) = capture.as_mut() else {
                // The file is still being made: the capture ends as it
                // begins, with no peak, and is not kept.
                return;
            };
            capture.cancelled = command == Command::Cancel;
            // On the thread's own context, as the bus's watch is.
            capture.deadline = Some(glib::MainContext::ref_thread_default().spawn_local(
                glib::clone!(
                    #[weak(rename_to = recorder)]
                    self,
                    async move {
                        glib::timeout_future(FINISHING).await;
                        if let Some(capture) = recorder.imp().capture.borrow_mut().as_mut() {
                            capture.deadline = None;
                        }
                        atomos_journal::say(
                            atomos_journal::Priority::Warning,
                            &SOUND_RECORDER_STREAM_NOT_ENDED,
                            "the recording's stream did not end within its bound",
                        );
                        recorder.ended(None);
                    }
                ),
            ));
            capture.pipeline.clone()
        };
        // A paused live source sends nothing: the end of stream is queued
        // first, so that it goes before any sound captured after.
        pipeline.send_event(gstreamer::event::Eos::new());
        if paused {
            self.set_pipeline_state(gstreamer::State::Playing);
        }
    }

    /// What the pipeline's bus says: a level, the end of the stream, a
    /// missing plugin, a failure or a warning.
    fn received(&self, message: &gstreamer::Message) {
        use gstreamer::MessageView;
        match message.view() {
            MessageView::Element(element) => {
                if let Ok(missing) = gstreamer_pbutils::MissingPluginMessage::parse(message) {
                    self.ended(Some(Error::Plugin {
                        description: missing.description().to_string(),
                    }));
                } else if let Some(structure) = element.structure()
                    && structure.has_name("level")
                {
                    self.measured(structure);
                }
            }
            MessageView::Eos(_) => self.ended(None),
            MessageView::Error(failure) => self.ended(Some(Error::Stream {
                source: failure.error(),
            })),
            MessageView::Warning(warning) => atomos_journal::say(
                atomos_journal::Priority::Warning,
                &SOUND_RECORDER_RECORDING_WARNED,
                format_args!(
                    "the recording's pipeline warns: {}",
                    atomos_desktop_kit::journal::said(&warning.error())
                ),
            ),
            _ => {}
        }
    }

    /// Takes a level's measurement: the first channel's peak, and the time
    /// its interval ends.
    fn measured(&self, structure: &gstreamer::StructureRef) {
        let peak = structure
            .get::<glib::ValueArray>("peak")
            .ok()
            .and_then(|peaks| peaks.first().and_then(|first| first.get::<f64>().ok()))
            .map_or(0.0, amplitude);
        let ended = structure
            .get::<u64>("running-time")
            .unwrap_or(0)
            .saturating_add(structure.get::<u64>("duration").unwrap_or(0));
        // A level comes on the capture's own bus, which goes with it.
        self.imp()
            .capture
            .borrow_mut()
            .iter_mut()
            .for_each(|capture| capture.peaks.push(peak));
        self.imp().duration.set(ended);
        self.notify_duration();
        self.emit_by_name::<()>("peak", &[&peak]);
    }

    /// Ends `capture`: the pipeline stopped, and the recording kept or
    /// deleted.
    fn finish(&self, capture: imp::Capture) {
        if let Some(deadline) = capture.deadline {
            deadline.abort();
        }
        let _ = capture.pipeline.set_state(gstreamer::State::Null);
        if capture.peaks.is_empty() {
            remove(&capture.path);
        } else {
            self.imp().kept.replace(Some(Kept {
                path: capture.path,
                peaks: capture.peaks,
                discarded: capture.cancelled,
            }));
        }
        self.imp().duration.set(0);
        self.notify_duration();
        self.set_state(State::Idle);
        if self.imp().kept.borrow().is_some() {
            self.emit_by_name::<()>("kept", &[]);
        }
    }

    /// Ends the recording, by `failure` where one ended it: the capture
    /// finished, keeping what was recorded, or -- where its file could not
    /// even be made -- the recorder back to idle. A failure is said.
    fn ended(&self, failure: Option<Error>) {
        let failed = failure.is_some();
        if failed {
            self.imp().failure.replace(failure);
        }
        match self.imp().capture.take() {
            Some(capture) => self.finish(capture),
            None => self.set_state(State::Idle),
        }
        if failed {
            self.emit_by_name::<()>("failed", &[]);
        }
    }
}

/// Makes the recordings directory and an empty file in it under the first
/// free name `template` offers with `extension` -- free of every file's
/// name shown without its extension -- made exclusively, so that no other
/// recording is written over.
fn created(directory: &Path, template: &str, extension: &str) -> Result<PathBuf, Error> {
    std::fs::create_dir_all(directory).map_err(|source| Error::Directory { source })?;
    // Read before the file is made; a name taken meanwhile is refused by
    // the exclusive creation, and the next one tried.
    let files = crate::places::files(directory);
    for name in naming::free(template, Some(extension), &files) {
        let path = directory.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(Error::File { source }),
        }
    }
    Err(Error::Unnamed)
}

/// Removes a file the recorder made and does not keep; one already gone is
/// no matter.
fn remove(path: &Path) {
    gio::File::for_path(path).delete_async(glib::Priority::DEFAULT, gio::Cancellable::NONE, |_| {});
}

/// The element `factory` makes.
fn element(factory: &'static str) -> Result<gstreamer::Element, Error> {
    named(factory, gstreamer::ElementFactory::make(factory).build())
}

/// The element `made`, or why the one named `element` could not be made.
fn named(
    element: &'static str,
    made: Result<gstreamer::Element, glib::BoolError>,
) -> Result<gstreamer::Element, Error> {
    made.map_err(|source| Error::Element { element, source })
}

/// The encoder of `encoding`: the profile's element, given its settings at
/// the quality chosen, each of the type its property is -- an enumeration's
/// by its number.
fn encoder(encoding: Encoding) -> Result<gstreamer::Element, Error> {
    let chosen = encoding.profile.encoder(encoding.quality);
    let encoder = element(chosen.element)?;
    for &(name, value) in chosen.settings {
        set(&encoder, chosen.element, name, value)?;
    }
    Ok(encoder)
}

/// Gives `encoder`, which the factory `element` made, its setting `name`
/// of `value`, of the type its property is -- an enumeration's by its
/// number: refused where it has no such setting, or none it can be given
/// so.
fn set(
    encoder: &gstreamer::Element,
    element: &'static str,
    name: &'static str,
    value: Value,
) -> Result<(), Error> {
    let refused = || Error::Setting {
        element,
        name,
        value,
    };
    let property = encoder.find_property(name).ok_or_else(refused)?;
    let given = match value {
        Value::Integer(integer) => glib::EnumClass::with_type(property.value_type())
            .map_or_else(|| Some(integer.to_value()), |class| class.to_value(integer)),
        Value::Real(real) => Some(real.to_value()),
    }
    .filter(|given| {
        given.type_().is_a(property.value_type())
            && property.flags().contains(glib::ParamFlags::WRITABLE)
    })
    .ok_or_else(refused)?;
    encoder.set_property_from_value(name, &given);
    Ok(())
}

/// The pipeline that records from `devices`' source -- the microphone
/// named `device`, or the default -- into `path`, encoded as `encoding`
/// says.
fn pipeline(
    devices: &Devices,
    device: Option<&str>,
    path: &Path,
    encoding: Encoding,
) -> Result<gstreamer::Pipeline, Error> {
    atomos_gstreamer::started().map_err(Error::Started)?;
    let source = named("source", (devices.source)(device))?;
    let convert = element("audioconvert")?;
    let level = element("level")?;
    // In front of the encoder what `encodebin` put there: a queue, so that
    // the encoder runs on a thread of its own, apart from the capture's,
    // the stream made whole, and the format, the rate and the channels the
    // encoder takes.
    let queue = element("queue")?;
    let whole = element("audiorate")?;
    let mix = element("audioconvert")?;
    let resample = element("audioresample")?;
    let encoder = encoder(encoding)?;
    let muxer = encoding.profile.muxer().map(element).transpose()?;
    let sink = element("filesink")?;
    sink.set_property("location", path);
    let channels = gstreamer::Caps::builder("audio/x-raw")
        .field("channels", encoding.channels.count())
        .build();
    let pipeline = gstreamer::Pipeline::new();
    pipeline
        .add_many([
            &source, &convert, &level, &queue, &whole, &mix, &resample, &encoder, &sink,
        ])
        .and_then(|()| muxer.as_ref().map_or(Ok(()), |muxer| pipeline.add(muxer)))
        .and_then(|()| source.link(&convert))
        .and_then(|()| {
            convert.link_filtered(&level, &gstreamer::Caps::new_empty_simple("audio/x-raw"))
        })
        .and_then(|()| gstreamer::Element::link_many([&level, &queue, &whole, &mix, &resample]))
        .and_then(|()| resample.link_filtered(&encoder, &channels))
        .and_then(|()| match &muxer {
            Some(muxer) => encoder.link(muxer).and_then(|()| muxer.link(&sink)),
            None => encoder.link(&sink),
        })?;
    Ok(pipeline)
}

#[cfg(test)]
mod tests {
    use atomos_sound_recorder_model::profile::Value;
    use gstreamer::prelude::*;

    use super::{Error, set};

    /// Technique: equivalence classes of a setting -- one the element has
    /// of the value's type, an enumeration's by its number, one of another
    /// type, one it has not. Oracle: the property read back, and the
    /// refusal naming the element and the setting.
    #[test]
    fn a_setting_is_given_by_its_type_and_one_the_element_cannot_take_is_refused() {
        atomos_gstreamer::start();
        atomos_gstreamer::started().expect("GStreamer");
        let identity = gstreamer::ElementFactory::make("identity")
            .build()
            .expect("identity, of GStreamer's own elements");
        set(&identity, "identity", "error-after", Value::Integer(7)).expect("an integer's");
        assert_eq!(identity.property::<i32>("error-after"), 7);
        let source = gstreamer::ElementFactory::make("audiotestsrc")
            .build()
            .expect("audiotestsrc, of the base plugins");
        set(&source, "audiotestsrc", "wave", Value::Integer(1)).expect("an enumeration's");
        let wave = source.property_value("wave");
        let (_, given) = glib::EnumValue::from_value(&wave).expect("an enumeration's value");
        assert_eq!(given.value(), 1);
        for (name, value) in [
            ("error-after", Value::Real(0.5)),
            ("atomos-no-such-setting", Value::Integer(1)),
        ] {
            let refused = set(&identity, "identity", name, value);
            assert!(
                matches!(refused, Err(Error::Setting { element: "identity", name: said, .. }) if said == name),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- the recordings
    /// directory refused, the recording's file refused, and the pipeline
    /// failed with `GStreamer`'s error. Oracle: the journal's content rule
    /// (CONTRIBUTING §12d): each says what failed, never the recording's
    /// path nor `GStreamer`'s text, which names the file.
    #[test]
    fn a_failure_says_what_failed_and_never_the_recording_s_path() {
        let refused = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            Error::Directory { source: refused() }.to_string(),
            "the recordings directory could not be made"
        );
        assert_eq!(
            Error::File { source: refused() }.to_string(),
            "the recording's file could not be created"
        );
        assert_eq!(
            Error::Stream {
                source: glib::Error::new(
                    gstreamer::ResourceError::OpenWrite,
                    "Could not open file \"/home/ada/Music/Recordings/Recording 1.ogg\" for writing."
                ),
            }
            .to_string(),
            "the recording's pipeline failed"
        );
    }
}
