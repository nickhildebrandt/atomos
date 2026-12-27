// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder: the view model of the recorder page, and the `GStreamer`
//! pipeline it records with (upstream's `Recorder`, `src/recorder.ts`).
//!
//! A recording is captured by `<source> ! audioconvert ! audio/x-raw !
//! level`, and encoded by the graph its [`Encoding`] lists -- `queue !
//! audiorate ! audioconvert ! audioresample ! audio/x-raw,channels=N !
//! <encoder> [! <muxer>]` -- into a `filesink`: the one catalogue of
//! encodings' encoder at its step and its container's muxer, each element
//! made by name with its settings (`atomos_gstreamer::element`), no
//! `encodebin` and no bin that chooses an element by rank (decision 0296
//! point 6). It is made anew for each recording, from the microphone the
//! preferences chose, in their format, step and channels, into a file
//! named with its format's extension (the port's D3). Its status
//! follows the model's [`State`]; its `duration` and each new peak come
//! from the `level` element's messages -- a peak every tenth of a second,
//! and the time the measured interval ends -- where upstream polled the
//! pipeline's position every 100 ms with a timer and kept it in a property
//! that held 32 microseconds at most.
//!
//! An MP3's file is made holding an empty Info frame, and the stream is
//! appended behind it, its encoder's samples counted as they go in.
//! Stopping sends the pipeline an end of stream and waits for it, so that
//! the encoder writes its last frames and the file is finished: FLAC's
//! `STREAMINFO` written anew at the file's head with its count of
//! samples, Ogg's last page marked the stream's end with its count of
//! samples (the model's [`Encoding`] says why nothing may stand between
//! them and the file), and an MP3's Info frame filled in place, on a
//! thread of its own, with its frames, bytes, seek points, the encoder's
//! delay and the padding behind the samples ([`mp3::finish`]); upstream
//! set the pipeline to `NULL` at once (#76). A recording that ends with no peak at all -- stopped before
//! a sound arrived -- is not kept. A recording cancelled is kept as well,
//! marked discarded: the window deletes it once its toast's Undo is not
//! taken (the rulebook, R23.8), where upstream asked first and deleted at
//! once. Whatever fails is kept as the recorder's failure, which the
//! window takes and says, and the recorder returns to idle -- but a
//! source that lost its sound server after it sent sound, as `pulsesrc`
//! does when `pipewire-pulse` is restarted, is replaced by one made anew of
//! the same microphone, and the recording goes on into the same file
//! ([`crate::devices`]).

mod imp;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use atomos_gstreamer::element::{Unconfigured, configured};
use atomos_sound_recorder_model::encoding::Encoding;
use atomos_sound_recorder_model::peaks::amplitude;
use atomos_sound_recorder_model::recorder::{Command, State};
use atomos_sound_recorder_model::{mp3, naming};
use gio::prelude::*;
use glib::subclass::prelude::*;
use gstreamer::prelude::*;

use crate::devices::{Devices, Source};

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

/// Why a recording failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `GStreamer` could not start.
    #[error("GStreamer could not start")]
    Started(#[source] glib::Error),
    /// The recordings directory could not be made.
    #[error("the recordings directory {path} could not be made")]
    Directory {
        /// The directory.
        path: PathBuf,
        /// What the file system said.
        #[source]
        source: std::io::Error,
    },
    /// The recording's file could not be made.
    #[error("the recording {path} could not be created")]
    File {
        /// The file.
        path: PathBuf,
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
    /// An element of the graph not made with the catalogue's settings:
    /// its plugin missing, or a setting it does not take -- the one maker's
    /// failure, in its own words.
    #[error(transparent)]
    Configured(#[from] Unconfigured),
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
    #[error("the recording's pipeline failed{}", debug.as_ref().map_or_default(|debug| format!(" ({debug})")))]
    Stream {
        /// `GStreamer`'s details, for the journal.
        debug: Option<String>,
        /// What `GStreamer` said.
        #[source]
        source: glib::Error,
    },
    /// A plugin the recording needs is missing.
    #[error("a GStreamer plugin is missing: {description}")]
    Plugin {
        /// What `GStreamer` says is missing.
        description: String,
    },
    /// An MP3's Info frame could not be filled: the recording is kept,
    /// playable, its length not said in it.
    #[error("the length of the recording {path} could not be written into it")]
    Finished {
        /// The file.
        path: PathBuf,
        /// Why the frame could not be filled.
        #[source]
        source: mp3::Unfinished,
    },
}

/// What an error on the pipeline's bus is to the recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The word of a source already replaced: past.
    Past,
    /// The source's lost sound server: the source is replaced.
    Lost,
    /// A failure that ends the recording.
    Fatal,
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
    /// %d") with the first free number and the format's extension. The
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
                let extension = encoding.format().extension();
                let head = encoding.info_frame().unwrap_or_default();
                let made =
                    gio::spawn_blocking(move || created(&directory, &template, extension, &head))
                        .await;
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
        let (pipeline, source, counted) = match pipeline(devices, device, &path, encoding) {
            Ok(made) => made,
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
            source,
            _watch: watch,
            path,
            counted,
            peaks: Vec::new(),
            cancelled: false,
            deadline: None,
        };
        // Stopped or cancelled while the file was being made: it ends as it
        // begins, with no peak.
        if self.state() == State::Finishing {
            self.finish(capture, false);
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
                        atomos_desktop_kit::journal::say(
                            atomos_journal::Priority::Warning,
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
    /// missing plugin, a failure or a warning. A failure that is the
    /// source's lost sound server replaces the source; one of a source
    /// already replaced is past.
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
            MessageView::Error(said) => {
                let failure = Error::Stream {
                    debug: said.debug().map(|debug| debug.to_string()),
                    source: said.error(),
                };
                match self.failed(said) {
                    Failure::Past => {}
                    Failure::Lost => self.reconnected(&failure),
                    Failure::Fatal => self.ended(Some(failure)),
                }
            }
            MessageView::Warning(warning) => atomos_desktop_kit::journal::failed(
                atomos_journal::Priority::Warning,
                "the recording's pipeline warns",
                &warning.error(),
            ),
            _ => {}
        }
    }

    /// What the error `failure` is to the recording: the word of a source
    /// already replaced; its source's lost sound server, while it records
    /// or is paused -- a stopped recording's end of stream went to that
    /// source, and a successor would never end; or a failure that ends it.
    fn failed(&self, failure: &gstreamer::message::Error) -> Failure {
        let capturing = matches!(self.state(), State::Recording | State::Paused);
        self.imp()
            .capture
            .borrow()
            .as_ref()
            .map_or(Failure::Fatal, |capture| {
                if crate::devices::left(&capture.pipeline, failure) {
                    Failure::Past
                } else if capturing && capture.source.lost(failure) {
                    Failure::Lost
                } else {
                    Failure::Fatal
                }
            })
    }

    /// The source lost its sound server, as `failure` says, after it sent
    /// sound: it is replaced by one made anew of the same microphone, which
    /// captures from the server's successor into the same file, and the
    /// journal hears it. Once until the successor sends sound: before, its
    /// own loss is a source that cannot capture, and ends the recording,
    /// as one that cannot be made or linked does.
    fn reconnected(&self, failure: &Error) {
        atomos_desktop_kit::journal::failed(
            atomos_journal::Priority::Notice,
            "the recording's sound server went, and it records on with its successor",
            failure,
        );
        let replaced = self.imp().capture.borrow_mut().as_mut().map(|capture| {
            let successor = named("source", capture.source.anew())?;
            capture
                .source
                .replace(successor, &capture.pipeline)
                .map_err(Error::from)
        });
        if let Some(Err(error)) = replaced {
            self.ended(Some(error));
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

    /// Ends `capture`, `failed` where a failure ended it: the pipeline
    /// stopped, and the recording deleted, or kept -- an MP3's Info frame
    /// filled first, on a thread of its own, with the samples its encoder
    /// took, while the recorder is still finishing.
    fn finish(&self, capture: imp::Capture, failed: bool) {
        let imp::Capture {
            pipeline,
            path,
            counted,
            peaks,
            cancelled,
            deadline,
            ..
        } = capture;
        if let Some(deadline) = deadline {
            deadline.abort();
        }
        let _ = pipeline.set_state(gstreamer::State::Null);
        if peaks.is_empty() {
            remove(&path);
            self.settled(None, failed);
            return;
        }
        let kept = Kept {
            path,
            peaks,
            discarded: cancelled,
        };
        let Some((counted, sample_bytes)) = counted else {
            self.settled(Some(kept), failed);
            return;
        };
        let samples = counted.load(Ordering::Relaxed) / sample_bytes;
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = recorder)]
            self,
            async move {
                let path = kept.path.clone();
                let filled = gio::spawn_blocking(move || {
                    finished(&path, samples).map_err(|source| Error::Finished { path, source })
                })
                .await
                .unwrap_or(Err(Error::Panicked));
                let unfinished = filled.err();
                let failed = failed || unfinished.is_some();
                if unfinished.is_some() {
                    recorder.imp().failure.replace(unfinished);
                }
                recorder.settled(Some(kept), failed);
            }
        ));
    }

    /// The recorder back to idle, having kept `kept` where a recording is
    /// kept, and said so -- and said a failure, where `failed`.
    fn settled(&self, kept: Option<Kept>, failed: bool) {
        let keeps = kept.is_some();
        if keeps {
            self.imp().kept.replace(kept);
        }
        self.imp().duration.set(0);
        self.notify_duration();
        self.set_state(State::Idle);
        if keeps {
            self.emit_by_name::<()>("kept", &[]);
        }
        if failed {
            self.emit_by_name::<()>("failed", &[]);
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
            Some(capture) => self.finish(capture, failed),
            None => self.settled(None, failed),
        }
    }
}

/// Makes the recordings directory and a file in it under the first free
/// name `template` offers with `extension` -- free of every file's name
/// shown without its extension -- made exclusively, so that no other
/// recording is written over, holding `head`: an MP3's empty Info frame,
/// which the stream is appended behind, or nothing.
fn created(
    directory: &Path,
    template: &str,
    extension: &str,
    head: &[u8],
) -> Result<PathBuf, Error> {
    std::fs::create_dir_all(directory).map_err(|source| Error::Directory {
        path: directory.to_owned(),
        source,
    })?;
    // Read before the file is made; a name taken meanwhile is refused by
    // the exclusive creation, and the next one tried.
    let files = crate::places::files(directory);
    for name in naming::free(template, Some(extension), &files) {
        let path = directory.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut file| file.write_all(head))
        {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(Error::File { path, source }),
        }
    }
    Err(Error::Unnamed)
}

/// Fills the Info frame of the MP3 at `path`, whose encoder took `samples`
/// samples of each channel, in place ([`mp3::finish`]).
fn finished(path: &Path, samples: u64) -> Result<(), mp3::Unfinished> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(mp3::Unfinished::Read)?;
    mp3::finish(&mut file, samples)
}

/// Removes a file the recorder made and does not keep; one already gone is
/// no matter.
fn remove(path: &Path) {
    gio::File::for_path(path).delete_async(glib::Priority::DEFAULT, gio::Cancellable::NONE, |_| {});
}

/// The element `made` -- or the source made of one -- or why the one
/// named `element` could not be made.
fn named<T>(element: &'static str, made: Result<T, glib::BoolError>) -> Result<T, Error> {
    made.map_err(|source| Error::Element { element, source })
}

/// The bytes the encoder took so far, counted as they go into it, and the
/// bytes one sample of every channel takes there.
type Counted = (Arc<AtomicU64>, u64);

/// The pipeline that records from `devices`' source -- the microphone
/// named `device`, or the default -- into `path`, encoded as `encoding`
/// says, its source, and -- for an MP3 -- what its encoder took: the
/// capture to the level, then `encoding`'s graph, element by element, then
/// the file, appended to behind the Info frame it already holds.
fn pipeline(
    devices: &Devices,
    device: Option<&str>,
    path: &Path,
    encoding: Encoding,
) -> Result<(gstreamer::Pipeline, Source, Option<Counted>), Error> {
    atomos_gstreamer::started().map_err(Error::Started)?;
    let captured = named("source", Source::made(devices.source, device))?;
    let source = captured.element();
    let convert = configured("audioconvert", &[])?;
    let level = configured("level", &[])?;
    let mut encoded = vec![level.clone()];
    let mut counted = None;
    for made in encoding.graph() {
        let element = configured(made.factory, &made.settings)?;
        if made.factory == encoding.encoder()
            && let Some(sample_bytes) = encoding.sample_bytes()
        {
            counted = Some((counting(&element), sample_bytes));
        }
        encoded.push(element);
    }
    let appends = encoding.info_frame().map(|_| ("append", true.to_string()));
    let sink = configured("filesink", appends.as_slice())?;
    sink.set_property("location", path);
    encoded.push(sink);
    let pipeline = gstreamer::Pipeline::new();
    crate::devices::timed(&pipeline);
    pipeline
        .add_many([source, &convert])
        .and_then(|()| pipeline.add_many(&encoded))
        .and_then(|()| source.link(&convert))
        .and_then(|()| {
            convert.link_filtered(&level, &gstreamer::Caps::new_empty_simple("audio/x-raw"))
        })
        .and_then(|()| gstreamer::Element::link_many(&encoded))?;
    Ok((pipeline, captured, counted))
}

/// The bytes `encoder` takes, counted on its sink pad as each buffer goes
/// in: what it encodes, once its last frames are written at the end of the
/// stream.
fn counting(encoder: &gstreamer::Element) -> Arc<AtomicU64> {
    let counted = Arc::new(AtomicU64::new(0));
    // An encoder always has its sink pad, and a buffer probe is given a
    // buffer.
    encoder.static_pad("sink").into_iter().for_each(|pad| {
        let adding = Arc::clone(&counted);
        pad.add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
            let size = info.buffer().map_or(0, |buffer| buffer.size());
            adding.fetch_add(u64::try_from(size).unwrap_or(u64::MAX), Ordering::Relaxed);
            gstreamer::PadProbeReturn::Ok
        });
    });
    counted
}
