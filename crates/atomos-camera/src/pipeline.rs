// SPDX-License-Identifier: GPL-3.0-or-later

//! The camera's pipeline: the viewfinder, the pictures and the videos.
//!
//! Upstream built it on `camerabin` (aperture's `viewfinder.rs`), the
//! element of `GStreamer`'s "bad" plugins that switches between a picture
//! and a video mode with its own capture sources, and whose replacement by
//! plain `PipeWire` sources upstream itself proposes (#166). Here it is a
//! pipeline of the base and good plugins alone:
//!
//! ```text
//! camera ! capsfilter ! [jpegdec] ! videoconvert ! videoflip ! tee
//!     tee. ! queue ! gtk4paintablesink                 the viewfinder
//!     tee. ! queue ! videoconvert ! vp9enc ! webmmux   a video, while it is recorded
//!     microphone ! audioconvert ! opusenc ! webmmux     its sound
//! ```
//!
//! - **The mode** the camera is held to is the model's choice
//!   ([`atomos_camera_model::mode::chosen`]), written as the caps filter's
//!   caps; a camera that sends JPEG is decoded by `jpegdec`.
//! - **The orientation** is `videoflip`'s, before the tee, so that the
//!   viewfinder, a picture and a video are turned alike by the camera's
//!   mounting rotation (upstream ignored it, #364); the viewfinder's mirror
//!   is the widget's, and nothing written is mirrored.
//! - **A picture** is the viewfinder's last frame -- the frame the person
//!   saw -- encoded by a pipeline of its own, `appsrc ! videoconvert !
//!   jpegenc ! filesink`, so that the camera's stream never waits for the
//!   encoder.
//! - **A video** is a branch added to the tee while it records, with the
//!   microphone's sound, in the model's profile: VP9 and Opus in `WebM`,
//!   royalty-free (the rulebook, R22.20; upstream's default was VP8). The
//!   muxer offsets its streams to begin at zero and carries the file's
//!   name as its title (upstream's videos were titled "Audio", #150). It
//!   ends by an end of stream through the branch, which the muxer finishes
//!   the file on before the branch is taken away: upstream set its
//!   pipeline to `NULL` when its window closed during a recording, and the
//!   file could not be played (#314). The branch is playing before the tee
//!   feeds it, and the tee lets it go before its end of stream enters it
//!   after its last frame: a branch that ended answers further frames with
//!   an end, which the tee would pass back to the camera, ending its
//!   stream. An end that does not reach the file within [`FINISHING`] ends
//!   the recording as failed, so that nothing waits on it for good. A
//!   camera given up
//!   while it records -- another one chosen, unplugged, failed, the window
//!   closed -- finishes the video first ([`Pipeline::retire`]).
//!
//! What happens on the streaming threads -- a recording's end, a failure --
//! reaches the window through the pipeline's bus, which GLib's main
//! context watches, as [`Happened`].

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use atomos_camera_model::mode::{Choice, Encoding};
use atomos_camera_model::orientation::Orientation;
use atomos_camera_model::profile::{self, Video};
use gstreamer::prelude::*;

/// The name of the message the recording's file sink posts when the end of
/// stream has reached it: the file is finished.
const RECORDED: &str = "atomos-camera-recorded";

/// How long a video's end of stream may take to reach its file: a video
/// that is not finished by then is ended as failed, its file as written.
pub const FINISHING: Duration = Duration::from_secs(5);

/// Why the pipeline could not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An element could not be made or linked: a plugin is missing.
    #[error("the camera's pipeline could not be built")]
    Built(#[source] glib::BoolError),
    /// The pipeline refused a state.
    #[error("the camera's pipeline could not change its state")]
    State(#[source] gstreamer::StateChangeError),
    /// The viewfinder has shown no frame yet.
    #[error("the camera has sent no picture yet")]
    NoFrame,
    /// The camera offers no mode the model takes: no fixed size, or only
    /// encodings the pipeline cannot decode.
    #[error("the camera offers no mode the Camera can show")]
    NoMode,
    /// A video is recorded already.
    #[error("a video is recorded already")]
    Recording,
    /// An element lacks a part every element of its kind has: a pipeline
    /// its bus, a queue or a file sink its sink pad, a tee a source pad.
    #[error("the {0} lacks a part every one has")]
    Malformed(&'static str),
    /// The microphone could not be readied: its source reaches the sound
    /// server as it is (`pulsesrc` connects in its first state), and none
    /// answered.
    #[error("the microphone could not reach the sound server")]
    Microphone(#[source] gstreamer::StateChangeError),
    /// The recording's file could not be opened: the branch is readied
    /// before it joins the pipeline, whose last state change would
    /// otherwise be the branch's failure, and keep any later branch from
    /// starting.
    #[error("the recording's file could not be opened")]
    Unopened(#[source] gstreamer::StateChangeError),
    /// The recording's branch could not start: an element refused to play.
    #[error("the recording's branch could not start")]
    Started(#[source] glib::BoolError),
    /// The recording's branch could not be linked to the camera's tee.
    #[error("the recording's branch could not be linked to the camera")]
    Linked(#[source] gstreamer::PadLinkError),
}

impl From<glib::BoolError> for Error {
    fn from(source: glib::BoolError) -> Self {
        Self::Built(source)
    }
}

impl From<gstreamer::StateChangeError> for Error {
    fn from(source: gstreamer::StateChangeError) -> Self {
        Self::State(source)
    }
}

/// What the pipeline says to its window.
#[derive(Debug)]
pub enum Happened {
    /// A picture is written, at its path.
    Photographed(PathBuf),
    /// A picture could not be written, at its path.
    Unphotographed(PathBuf, glib::Error),
    /// A video is finished, at its path.
    Recorded(PathBuf),
    /// A video failed, at its path; what was written of it is kept.
    Unrecorded(PathBuf, glib::Error),
    /// The camera's stream failed.
    Failed(glib::Error),
}

/// A picture while it is written, by a pipeline of its own.
#[derive(Debug)]
struct Still {
    /// Its pipeline.
    graph: gstreamer::Pipeline,
    /// Its file.
    path: PathBuf,
    /// The watch of its pipeline's bus, which goes with it.
    _watch: gstreamer::bus::BusWatchGuard,
}

/// A video while it is recorded.
#[derive(Debug)]
struct Recording {
    /// Its branch.
    bin: gstreamer::Bin,
    /// The tee's pad that feeds it.
    pad: gstreamer::Pad,
    /// The branch's pad the tee feeds.
    entry: gstreamer::GhostPad,
    /// The microphone's source.
    microphone: gstreamer::Element,
    /// Its file.
    path: PathBuf,
    /// The pipeline's running time as it began.
    began: gstreamer::ClockTime,
    /// Whether its end of stream is on its way.
    ending: bool,
}

/// The camera's pipeline, shown by the viewfinder.
pub struct Pipeline {
    /// The pipeline.
    graph: gstreamer::Pipeline,
    /// The tee every branch hangs from.
    tee: gstreamer::Element,
    /// The viewfinder's sink.
    sink: gstreamer::Element,
    /// The mode the camera is held to.
    choice: Choice,
    /// The video being recorded.
    recording: RefCell<Option<Recording>>,
    /// The pictures being written.
    stills: RefCell<Vec<Still>>,
    /// What the pipeline says is said to.
    said: Box<dyn Fn(Happened)>,
    /// The watch of the pipeline's bus.
    watch: RefCell<Option<gstreamer::bus::BusWatchGuard>>,
    /// Whether the camera is given up, and stops once its video is
    /// finished: what its stream does then is no one's concern.
    retired: Cell<bool>,
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Pipeline")
            .field("graph", &self.graph)
            .field("recording", &self.recording)
            .finish_non_exhaustive()
    }
}

impl Pipeline {
    /// The pipeline of `source`, held to `choice` and turned by
    /// `orientation`, saying what happens to `said`. Not yet playing.
    ///
    /// # Errors
    ///
    /// Where an element is missing or cannot be linked.
    pub fn new(
        source: &gstreamer::Element,
        choice: &Choice,
        orientation: Orientation,
        said: impl Fn(Happened) + 'static,
    ) -> Result<Rc<Self>, Error> {
        let pipeline = gstreamer::Pipeline::with_name("camera");
        let filter = gstreamer::ElementFactory::make("capsfilter")
            .property("caps", crate::modes::caps(choice))
            .build()?;
        let convert = gstreamer::ElementFactory::make("videoconvert").build()?;
        let flip = gstreamer::ElementFactory::make("videoflip")
            .property_from_str("video-direction", orientation.word())
            .build()?;
        let tee = gstreamer::ElementFactory::make("tee")
            .property("allow-not-linked", true)
            .build()?;
        let queue = gstreamer::ElementFactory::make("queue")
            .property_from_str("leaky", "downstream")
            .property("max-size-buffers", 2_u32)
            .build()?;
        let sink = gstreamer::ElementFactory::make("gtk4paintablesink")
            .name("viewfinder")
            .build()?;
        pipeline.add_many([source, &filter, &convert, &flip, &tee, &queue, &sink])?;
        let mut chain = vec![source.clone(), filter];
        if choice.encoding == Encoding::Jpeg {
            let decoder = gstreamer::ElementFactory::make("jpegdec").build()?;
            pipeline.add(&decoder)?;
            chain.push(decoder);
        }
        chain.extend([convert, flip, tee.clone(), queue, sink.clone()]);
        gstreamer::Element::link_many(&chain)?;
        let built = Rc::new(Self {
            graph: pipeline,
            tee,
            sink,
            choice: choice.clone(),
            recording: RefCell::new(None),
            stills: RefCell::new(Vec::new()),
            said: Box::new(said),
            watch: RefCell::new(None),
            retired: Cell::new(false),
        });
        let bus = built.graph.bus().ok_or(Error::Malformed("pipeline"))?;
        // The watch is the pipeline's, and goes with it.
        let watched = bus.add_watch_local(glib::clone!(
            #[weak(rename_to = pipeline)]
            built,
            #[upgrade_or]
            glib::ControlFlow::Break,
            move |_, message| {
                pipeline.handle(message);
                glib::ControlFlow::Continue
            }
        ));
        built.watch.replace(Some(watched?));
        Ok(built)
    }

    /// The mode the camera is held to.
    #[must_use]
    pub fn choice(&self) -> &Choice {
        &self.choice
    }

    /// The paintable the viewfinder shows.
    #[must_use]
    pub fn paintable(&self) -> gtk::gdk::Paintable {
        self.sink.property("paintable")
    }

    /// Plays the camera.
    ///
    /// # Errors
    ///
    /// Where the pipeline refuses to play.
    pub fn play(&self) -> Result<(), Error> {
        self.graph.set_state(gstreamer::State::Playing)?;
        Ok(())
    }

    /// Gives the camera up: at once where no video is recorded, and once the
    /// video is finished -- [`FINISHING`] at most -- where one is.
    pub fn retire(self: &Rc<Self>) {
        self.retired.set(true);
        if self.is_recording() {
            self.stop_recording();
        } else {
            self.stop();
        }
    }

    /// Stops the camera and every branch at once. A picture still being
    /// written is cut off with it, and said as not taken: its file is not
    /// a whole picture.
    fn stop(&self) {
        let _ = self.graph.set_state(gstreamer::State::Null);
        for still in self.stills.take() {
            let _ = still.graph.set_state(gstreamer::State::Null);
            let cut = glib::Error::new(
                gstreamer::ResourceError::Write,
                "the picture was cut off: its camera was given up before it was written",
            );
            (self.said)(Happened::Unphotographed(still.path, cut));
        }
        self.watch.take();
    }

    /// Writes the frame the viewfinder shows to `path`, a JPEG file that
    /// exists and is empty; [`Happened::Photographed`] says when it is
    /// written.
    ///
    /// # Errors
    ///
    /// Where no frame was shown yet, or the encoder cannot be built.
    pub fn photograph(self: &Rc<Self>, path: &Path) -> Result<(), Error> {
        let sample: gstreamer::Sample = self
            .sink
            .property::<Option<gstreamer::Sample>>("last-sample")
            .ok_or(Error::NoFrame)?;
        let caps = sample.caps().ok_or(Error::NoFrame)?.to_owned();
        let still = gstreamer::Pipeline::with_name("picture");
        let source = gstreamer::ElementFactory::make("appsrc")
            .property("caps", &caps)
            .property_from_str("format", "time")
            .build()?;
        let convert = gstreamer::ElementFactory::make("videoconvert").build()?;
        let encoder = gstreamer::ElementFactory::make(profile::PICTURE.encoder)
            .property(
                "quality",
                i32::try_from(profile::PICTURE.quality).unwrap_or(100),
            )
            .property_from_str("idct-method", profile::PICTURE.transform)
            .build()?;
        let file = gstreamer::ElementFactory::make("filesink")
            .property("location", path)
            .build()?;
        still.add_many([&source, &convert, &encoder, &file])?;
        gstreamer::Element::link_many([&source, &convert, &encoder, &file])?;
        let written = path.to_owned();
        let watched = still.clone();
        let bus = still.bus().ok_or(Error::Malformed("picture's pipeline"))?;
        // The watch is kept with the picture's pipeline among the camera
        // pipeline's pictures, and goes with them.
        let watch = bus.add_watch_local(glib::clone!(
            #[weak(rename_to = pipeline)]
            self,
            #[upgrade_or]
            glib::ControlFlow::Break,
            move |_, message| {
                still_message(&pipeline, &watched, &written, message);
                glib::ControlFlow::Continue
            }
        ))?;
        still.set_state(gstreamer::State::Playing)?;
        let _ = source.emit_by_name::<gstreamer::FlowReturn>("push-sample", &[&sample]);
        let _ = source.emit_by_name::<gstreamer::FlowReturn>("end-of-stream", &[]);
        self.stills.borrow_mut().push(Still {
            graph: still,
            path: path.to_owned(),
            _watch: watch,
        });
        Ok(())
    }

    /// Records a video to `path`, a `WebM` file that exists and is empty,
    /// with the sound of `microphone`, in `video`'s profile;
    /// [`Self::stop_recording`] ends it and [`Happened::Recorded`] says when
    /// it is finished.
    ///
    /// # Errors
    ///
    /// Where a video is recorded already, an element cannot be built, or
    /// the branch cannot start.
    pub fn record(
        &self,
        path: &Path,
        microphone: gstreamer::Element,
        video: &Video,
    ) -> Result<(), Error> {
        if self.recording.borrow().is_some() {
            return Err(Error::Recording);
        }
        let (bin, ghost) = branch(path, &microphone, video)?;
        let pad = self
            .tee
            .request_pad_simple("src_%u")
            .ok_or(Error::Malformed("camera's tee"))?;
        // The branch plays before the tee feeds it (an unlinked pad of the
        // tee is passed over); a branch that does not start or link is
        // taken away again, and nothing is recorded. The microphone is
        // readied first, so that a sound server that does not answer is
        // said as that, not as the file.
        let fed = microphone
            .set_state(gstreamer::State::Ready)
            .map_err(Error::Microphone)
            .and_then(|_| {
                bin.set_state(gstreamer::State::Ready)
                    .map_err(Error::Unopened)
            })
            .and_then(|_| self.graph.add(&bin).map_err(Error::from))
            .and_then(|()| bin.sync_state_with_parent().map_err(Error::Started))
            .and_then(|()| pad.link(&ghost).map_err(Error::Linked));
        if let Err(error) = fed {
            self.tee.release_request_pad(&pad);
            let _ = bin.set_state(gstreamer::State::Null);
            let _ = self.graph.remove(&bin);
            return Err(error);
        }
        let began = self.graph.current_running_time().unwrap_or_default();
        self.recording.replace(Some(Recording {
            bin,
            pad,
            entry: ghost,
            microphone,
            path: path.to_owned(),
            began,
            ending: false,
        }));
        Ok(())
    }

    /// How long the video being recorded has run: none where none is.
    #[must_use]
    pub fn recorded(&self) -> Option<gstreamer::ClockTime> {
        let began = self.recording.borrow().as_ref()?.began;
        let now = self.graph.current_running_time()?;
        Some(now.saturating_sub(began))
    }

    /// Whether a video is being recorded, or finished.
    #[must_use]
    pub fn is_recording(&self) -> bool {
        self.recording.borrow().is_some()
    }

    /// Ends the video being recorded: an end of stream through its picture
    /// and its sound finishes the file -- within [`FINISHING`], or the video is ended as
    /// failed.
    pub fn stop_recording(self: &Rc<Self>) {
        let (path, begun) = {
            let mut recording = self.recording.borrow_mut();
            let Some(recording) = recording.as_mut().filter(|recording| !recording.ending) else {
                return;
            };
            recording.ending = true;
            // The tee lets the branch go first: a branch that ended answers
            // the frames it is still fed with an end, which the tee would
            // pass back to the camera. The end of stream then enters the
            // branch after its last frame.
            self.detach(recording);
            // A branch the camera's stream has not begun in holds no frame,
            // and its end would finish no file.
            let begun = recording
                .entry
                .sticky_event::<gstreamer::event::Segment>(0)
                .is_some();
            if begun {
                recording.entry.send_event(gstreamer::event::Eos::new());
                recording
                    .microphone
                    .send_event(gstreamer::event::Eos::new());
            }
            (recording.path.clone(), begun)
        };
        if !begun {
            let unbegun = glib::Error::new(
                gstreamer::StreamError::Failed,
                "the video was stopped before its first frame",
            );
            self.finish(&path.clone(), Happened::Unrecorded(path, unbegun));
            return;
        }
        // The bound holds the pipeline, so that a camera given up lives on
        // until its video is finished.
        let pipeline = Rc::clone(self);
        glib::timeout_add_local_once(FINISHING, move || {
            let late = glib::Error::new(
                gstreamer::ResourceError::Write,
                "the video's end did not reach its file in time",
            );
            pipeline.finish(&path.clone(), Happened::Unrecorded(path, late));
        });
    }

    /// Takes the branch recording to `path` away, where it still records,
    /// and says how it ended -- nothing where it is finished already; a
    /// camera given up stops with it.
    fn finish(&self, path: &Path, happened: Happened) {
        let recording = self
            .recording
            .borrow_mut()
            .take_if(|recording| recording.path == path);
        if let Some(recording) = recording {
            self.detach(&recording);
            let _ = recording.bin.set_state(gstreamer::State::Null);
            let _ = self.graph.remove(&recording.bin);
            (self.said)(happened);
        }
        if self.retired.get() {
            self.stop();
        }
    }

    /// Lets `recording`'s branch go from the tee -- once.
    fn detach(&self, recording: &Recording) {
        if let Some(peer) = recording.pad.peer() {
            let _ = recording.pad.unlink(&peer);
            self.tee.release_request_pad(&recording.pad);
        }
    }

    /// What the pipeline's bus says.
    fn handle(&self, message: &gstreamer::Message) {
        let within = |bin: &gstreamer::Bin| {
            message
                .src()
                .is_some_and(|source| source.has_as_ancestor(bin))
        };
        let recording = self
            .recording
            .borrow()
            .as_ref()
            .filter(|recording| within(&recording.bin))
            .map(|recording| recording.path.clone());
        match (message.view(), recording) {
            (gstreamer::MessageView::Application(application), Some(path))
                if application
                    .structure()
                    .is_some_and(|structure| structure.name() == RECORDED) =>
            {
                self.finish(&path.clone(), Happened::Recorded(path));
            }
            // An error of the recording's branch ends the recording.
            (gstreamer::MessageView::Error(error), Some(path)) => {
                self.finish(&path.clone(), Happened::Unrecorded(path, error.error()));
            }
            // One of the camera's ends the stream, and so does the camera's
            // end of stream: its node is gone. A branch taken away still
            // posts what its threads met on their way out, from an element
            // no longer in the pipeline, and a camera given up says nothing
            // more: the recording's failure is said once.
            (gstreamer::MessageView::Error(error), None)
                if within(self.graph.upcast_ref()) && !self.retired.get() =>
            {
                (self.said)(Happened::Failed(error.error()));
            }
            (gstreamer::MessageView::Eos(_), None) if !self.retired.get() => {
                (self.said)(Happened::Failed(glib::Error::new(
                    gstreamer::StreamError::Failed,
                    "the camera's stream ended",
                )));
            }
            _ => {}
        }
    }
}

/// The branch that records a video to `path` with the sound of
/// `microphone` in `video`'s profile, and the pad the tee feeds it on:
/// built, not yet in the pipeline.
fn branch(
    path: &Path,
    microphone: &gstreamer::Element,
    video: &Video,
) -> Result<(gstreamer::Bin, gstreamer::GhostPad), Error> {
    let bin = gstreamer::Bin::with_name("recording");
    // A branch that cannot keep up -- an encoder too slow, a microphone
    // that sends nothing -- drops frames of its own, and never holds
    // the viewfinder.
    let queue = gstreamer::ElementFactory::make("queue")
        .property_from_str("leaky", "downstream")
        .build()?;
    let convert = gstreamer::ElementFactory::make("videoconvert").build()?;
    let encoder = gstreamer::ElementFactory::make(video.encoder)
        .property("deadline", 1_i64)
        .property("cpu-used", 8_i32)
        .property("row-mt", true)
        .property("threads", i32::try_from(video.threads).unwrap_or(1))
        .property(
            "target-bitrate",
            i32::try_from(video.bitrate).unwrap_or(i32::MAX),
        )
        .property(
            "keyframe-max-dist",
            i32::try_from(video.keyframe_distance).unwrap_or(i32::MAX),
        )
        .build()?;
    let buffered = gstreamer::ElementFactory::make("queue").build()?;
    let title = path
        .file_stem()
        .map_or_default(|stem| stem.to_string_lossy().into_owned());
    let muxer = gstreamer::ElementFactory::make(video.muxer)
        .property("offset-to-zero", true)
        .build()?;
    let tags = muxer
        .dynamic_cast_ref::<gstreamer::TagSetter>()
        .ok_or(Error::Malformed("recording's muxer"))?;
    let mut list = gstreamer::TagList::new();
    list.make_mut()
        .add::<gstreamer::tags::Title>(&title.as_str(), gstreamer::TagMergeMode::Replace);
    tags.merge_tags(&list, gstreamer::TagMergeMode::Replace);
    let file = gstreamer::ElementFactory::make("filesink")
        .property("location", path)
        .build()?;
    let sound = gstreamer::ElementFactory::make("audioconvert").build()?;
    let resample = gstreamer::ElementFactory::make("audioresample").build()?;
    let opus = gstreamer::ElementFactory::make(video.audio_encoder).build()?;
    let sounded = gstreamer::ElementFactory::make("queue").build()?;
    bin.add_many([
        &queue, &convert, &encoder, &buffered, &muxer, &file, microphone, &sound, &resample, &opus,
        &sounded,
    ])?;
    gstreamer::Element::link_many([&queue, &convert, &encoder, &buffered, &muxer, &file])?;
    gstreamer::Element::link_many([microphone, &sound, &resample, &opus, &sounded, &muxer])?;
    let entry = queue
        .static_pad("sink")
        .ok_or(Error::Malformed("recording's queue"))?;
    let ghost = gstreamer::GhostPad::with_target(&entry)?;
    bin.add_pad(&ghost)?;
    // The file is finished when the end of stream reaches its sink:
    // said on the bus, to the main context.
    let reached = file.clone();
    file.static_pad("sink")
        .ok_or(Error::Malformed("recording's file sink"))?
        .add_probe(gstreamer::PadProbeType::EVENT_DOWNSTREAM, move |_, info| {
            if let Some(gstreamer::PadProbeData::Event(event)) = &info.data
                && event.type_() == gstreamer::EventType::Eos
            {
                let _ = reached.post_message(
                    gstreamer::message::Application::builder(gstreamer::Structure::new_empty(
                        RECORDED,
                    ))
                    .src(&reached)
                    .build(),
                );
            }
            gstreamer::PadProbeReturn::Ok
        });
    Ok((bin, ghost))
}

/// What a picture's pipeline says: its end of stream -- the file is
/// written -- or its failure. Either ends it, and its watch with it.
fn still_message(
    pipeline: &Pipeline,
    still: &gstreamer::Pipeline,
    path: &Path,
    message: &gstreamer::Message,
) {
    let happened = match message.view() {
        gstreamer::MessageView::Eos(_) => Happened::Photographed(path.to_owned()),
        gstreamer::MessageView::Error(error) => {
            Happened::Unphotographed(path.to_owned(), error.error())
        }
        _ => return,
    };
    let _ = still.set_state(gstreamer::State::Null);
    let ended: Vec<_> = {
        let mut stills = pipeline.stills.borrow_mut();
        let (ended, kept) = stills.drain(..).partition(|kept| kept.graph == *still);
        *stills = kept;
        ended
    };
    (pipeline.said)(happened);
    drop(ended);
}
