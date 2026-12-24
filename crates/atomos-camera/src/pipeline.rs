// SPDX-License-Identifier: GPL-3.0-or-later

//! The camera's pipeline: the viewfinder, the pictures and the videos.
//!
//! Upstream built it on `camerabin` (aperture's `viewfinder.rs`), the
//! element of `GStreamer`'s "bad" plugins that switches between a picture
//! and a video mode with its own capture sources, and whose replacement by
//! plain `PipeWire` sources upstream itself proposes (#166). Here it is a
//! pipeline of the base and good plugins, the VA plugin and `jpegparse` of
//! the "bad" ones and `GStreamer`'s GL where the machine's graphics
//! processor works through them, and one element of the program's own:
//!
//! ```text
//! camera ! capsfilter ! [jpegparse ! vajpegdec | jpegdec] ! tee
//!     tee. ! queue ! atomoscameradmadrm ! converter ! gtk4paintablesink      the viewfinder
//!     tee. ! queue ! [vapostproc] ! videoconvert ! videoflip ! vp9enc ! webmmux   a video
//!     microphone ! audioconvert ! opusenc ! webmmux                              its sound, where it records any
//!     tee. ! valve ! queue ! videorate ! [vapostproc] ! videoconvert ! GRAY8 ! fakesink   QR codes
//! ```
//!
//! - **The mode** the camera is held to is the model's choice
//!   ([`atomos_camera_model::mode::chosen`]), written as the caps filter's
//!   caps; a camera that sends JPEG is decoded by the first decoder of the
//!   list the window is given that `GStreamer` has
//!   ([`atomos_camera_model::path::JPEG_DECODERS`]: the graphics
//!   processor's through VA-API, then the processor's), after `jpegparse`
//!   where the decoder asks for what the frames' headers say
//!   ([`needs_parser`]), and failing the stream after a second of frames
//!   it could not decode ([`DECODING_ERRORS`]).
//! - **The viewfinder** takes the camera's -- or the decoder's -- frame as
//!   it is wherever GTK can: [`crate::dmadrm`] offers it as the DMA-BUF it
//!   is, the converter passes it on untouched, and GTK draws it on the
//!   graphics processor or hands it to the compositor through the
//!   window's `GtkGraphicsOffload` (the rulebook, R22.17 and R22.18). A
//!   format GTK takes neither as a DMA-BUF nor from system memory is
//!   converted by the graphics processor where it can, and by the
//!   processor otherwise ([`conversion`]); which way was taken is said
//!   once the first frame is shown ([`Pipeline::path`]).
//! - **The orientation** of the viewfinder -- the sensor's mounting
//!   corrected, a front camera mirrored -- is GTK's, a transform of the
//!   paintable's drawing ([`orient`]); a picture and a video are turned by
//!   `videoflip` in their own branches, never mirrored, as their encoders
//!   need their frames in system memory anyway. Upstream ignored the
//!   rotation (#364).
//! - **The start** is off the main thread (decision 0223's consequence,
//!   roadmap M22.91): `pipewiresrc` waits for its stream's link within its
//!   change to playing, at most its 30 seconds where no session manager
//!   links it, so the change runs on `GStreamer`'s own thread
//!   (`gst_element_call_async`), and a refusal reaches the window on the
//!   bus like any other failure -- the decoder's own as
//!   [`Happened::Undecoded`], which another decoder may not have.
//! - **A picture** is the last frame the camera sent the viewfinder, kept
//!   as it passes the tee, encoded by a pipeline of its own, `appsrc !
//!   [vapostproc] ! videoconvert ! videoflip ! jpegenc ! filesink` (or
//!   `pngenc`, the person's choice), so that the camera's stream never
//!   waits for the encoder.
//! - **A capture's frames** are brought to system memory by the cheapest
//!   step that can ([`downloader`]): none for frames under system memory's
//!   caps -- a camera's DMA-BUF among them, which the processor reads where
//!   it lies -- and VA-API's post-processor for frames under a DMA-BUF's
//!   or VA's own caps, the graphics processor's decoder's.
//! - **A video** is a branch added to the tee while it records, with the
//!   microphone's sound where the person records sound, in the model's
//!   profile: VP9 or AV1 and Opus in `WebM`, royalty-free (the rulebook,
//!   R22.20; upstream's default was VP8). The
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
//! - **QR codes** are read, in the code mode alone, by a branch of their
//!   own, whose valve lets no frame in otherwise, so that nothing is
//!   brought to system memory for it while codes are not read: behind the
//!   valve, the frames' luminance, the one plane a QR code is read from
//!   (upstream's `code_detector.rs` reads the Y plane alike), handed to
//!   `atomos-qr` on the branch's own thread behind a queue that keeps one
//!   frame and drops the rest, so that reading never holds the viewfinder;
//!   at most [`READINGS`] frames a second are read -- the others dropped by
//!   `videorate` before any work is done on them, their download from the
//!   graphics processor among it ([`downloader`]) --, as a person holds a
//!   code up for seconds. Each code read is said as [`Happened::Code`].
//! - **A camera that stops sending frames** once it streamed fails, as one
//!   whose stream errs does ([`Happened::Failed`]): a viewfinder that
//!   stands still says nothing to the person, and a video recorded on
//!   would hold no frame of what they film. It is said once no frame has
//!   passed the tee for its bound ([`stall_bound`]), from the first frame
//!   the window shows on ([`Pipeline::detect_stalls`]); the video being
//!   recorded is finished with the frames it took. The failure is final,
//!   as every failure of the camera's stream is: a camera that sends again
//!   later is opened again by the person, as one unplugged and plugged in
//!   (Chromium, whose bound of frame periods [`STALL_PERIODS`] is, mutes a
//!   video track instead and unmutes it as frames come back).
//!
//! What happens on the streaming threads -- a recording's end, a failure --
//! reaches the window through the pipeline's bus, which GLib's main
//! context watches, as [`Happened`].

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_camera_model::mode::{Choice, Encoding, Rate};
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_camera_model::path::{self as way, Drawing, Shown, Unit};
use atomos_camera_model::profile::{self, Picture, Video, VideoFormat};
use atomos_journal::Priority;
use gstreamer::prelude::*;
use gstreamer_base::prelude::*;

use crate::dmadrm::{self, DmaDrm};
use crate::gallery::Capture;

/// The name of the message the recording's file sink posts when the end of
/// stream has reached it: the file is finished.
const RECORDED: &str = "atomos-camera-recorded";

/// The name of the message the codes' branch posts for each code it read,
/// its payload in the field [`PAYLOAD`].
pub const CODE: &str = "atomos-camera-code";

/// The field of a [`CODE`] message that holds the code's bytes.
pub const PAYLOAD: &str = "payload";

/// The name of the codes' branch's sink.
pub const CODES: &str = "codes";

/// The most frames a second the codes' branch reads.
pub const READINGS: i32 = 5;

/// The caps feature of a texture of the graphics processor's, as
/// `GStreamer`'s GL hands one over.
const GL_MEMORY: &str = "memory:GLMemory";

/// How long a video's end of stream may take to reach its file: a video
/// that is not finished by then is ended as failed, its file as written.
pub const FINISHING: Duration = Duration::from_secs(5);

/// The decoding errors in a row a JPEG decoder passes over before it fails
/// the stream (its `max-errors`, which `GStreamer` sets to pass over every
/// one): a second's frames at 30 a second. A damaged frame now and then is
/// dropped; a decoder that decodes none fails, and where it was the
/// graphics processor's before the first frame, the processor's takes over.
pub const DECODING_ERRORS: i32 = 30;

/// The least time a camera that streams may send no frame before it is
/// said to have stopped ([`stall_bound`]): chosen, not measured, 25 frame
/// periods of a mode of 5 frames a second, the fewest a camera's mode
/// commonly offers, so that a camera whose frames slow down -- a long
/// exposure in the dark -- is not taken for one that stopped.
pub const STALL_FLOOR: Duration = Duration::from_secs(5);

/// The frame periods of its mode a camera that streams may send no frame
/// in before it is said to have stopped, where they last longer than
/// [`STALL_FLOOR`]: the bound after which Chromium mutes a video track
/// (`kNormalFrameTimeoutInFrameIntervals`, `video_track_adapter.cc`), for
/// a camera of few frames a second.
pub const STALL_PERIODS: u32 = 25;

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
    /// The camera sends JPEG, and none of the decoders the window was
    /// given is installed.
    #[error("the camera sends JPEG, and no decoder of it is installed")]
    NoDecoder,
    /// The decoder of the camera's JPEG could not be made, linked to the
    /// camera or started: the decoder's own failure, which another decoder
    /// may not have.
    #[error("the camera's decoder could not be made, linked or started")]
    Decoding(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The viewfinder's paintable lacks the orientation it is drawn in, or
    /// the turn asked of it.
    #[error("the viewfinder cannot be drawn turned by {0}")]
    Unturned(&'static str),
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

impl Error {
    /// The decoder's own failure, `source`.
    fn decoding(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Decoding(Box::new(source))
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
    /// A picture is written.
    Photographed(Capture),
    /// A picture could not be written, at its path.
    Unphotographed(PathBuf, glib::Error),
    /// A video is finished.
    Recorded(Capture),
    /// A video failed, at its path; what was written of it is kept.
    Unrecorded(PathBuf, glib::Error),
    /// A QR code was read: its payload.
    Code(Vec<u8>),
    /// The camera's stream failed.
    Failed(glib::Error),
    /// The camera's stream failed in the decoder of its JPEG frames.
    Undecoded(glib::Error),
}

/// The camera's last frame, kept for a picture while the camera runs, and
/// when it came.
#[derive(Debug, Default)]
struct Kept {
    /// Whether the camera stopped: no frame is kept any more.
    stopped: bool,
    /// The frame.
    frame: Option<gstreamer::Buffer>,
    /// When the last frame passed, on the monotonic clock: the pipeline's
    /// clock may be the camera's own, which stands still with its frames.
    arrived: Option<Instant>,
}

impl Kept {
    /// Keeps the frame `data` carries, while the camera runs, as come at
    /// `now`: a frame on its way as the camera stops is not kept, so that
    /// none of the camera's buffers outlives its stream.
    fn keep(&mut self, data: Option<&gstreamer::PadProbeData>, now: Instant) {
        if let Some(gstreamer::PadProbeData::Buffer(frame)) = data
            && !self.stopped
        {
            self.frame = Some(frame.clone());
            self.arrived = Some(now);
        }
    }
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
    /// The microphone's source, where the video records sound.
    microphone: Option<gstreamer::Element>,
    /// Its file.
    path: PathBuf,
    /// The media type its file is written as.
    media_type: &'static str,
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
    /// The viewfinder's branch.
    viewfinder: Viewfinder,
    /// The mode the camera is held to.
    choice: Choice,
    /// The decoder of a JPEG camera's frames, and who it is.
    decoder: Option<Unit>,
    /// The elements that decode a JPEG camera's frames: the decoder, after
    /// `jpegparse` where the decoder needs it ([`needs_parser`]).
    decoding: Vec<gstreamer::Element>,
    /// How a picture and a video are turned.
    orientation: Orientation,
    /// The last frame the camera sent the viewfinder, a picture's frame.
    latest: Arc<Mutex<Kept>>,
    /// The video being recorded.
    recording: RefCell<Option<Recording>>,
    /// The valve of the branch that reads QR codes: open while they are
    /// read.
    valve: gstreamer::Element,
    /// The pictures being written.
    stills: RefCell<Vec<Still>>,
    /// What the pipeline says is said to.
    said: Box<dyn Fn(Happened)>,
    /// The watch of the pipeline's bus.
    watch: RefCell<Option<gstreamer::bus::BusWatchGuard>>,
    /// Whether the camera is given up, and stops once its video is
    /// finished: what its stream does then is no one's concern.
    retired: Cell<bool>,
    /// Whether the camera is stopped: a start not yet begun on
    /// `GStreamer`'s thread is not begun then.
    halted: Arc<AtomicBool>,
    /// How long the camera may send no frame once it streams
    /// ([`stall_bound`]).
    stall: Duration,
    /// The check whether the camera still sends frames, once it is due:
    /// none before [`Pipeline::detect_stalls`], or once the camera stopped.
    stall_check: RefCell<Option<glib::SourceId>>,
    /// Held by each change of the pipeline's state on `GStreamer`'s
    /// thread, so that a stop waits for a start under way and never runs
    /// before it.
    turn: Arc<Mutex<()>>,
}

/// A pipeline let go of stops: `GStreamer` expects elements in the `NULL`
/// state before their last reference goes, and one freed while it plays is
/// freed under its own streaming threads.
impl Drop for Pipeline {
    /// Stops as every stop does (`stop`, through `halt`): the state set to
    /// `NULL` on `GStreamer`'s thread after a start under way, a start not
    /// yet begun not begun, and the pipeline held by that change until it
    /// is done. This is the floor, not the way to give a camera up: a video
    /// recorded still is cut off unfinished here, which
    /// [`Pipeline::retire`] finishes first -- the window retires its camera
    /// as it goes, closed or destroyed.
    fn drop(&mut self) {
        self.stop();
    }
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
    /// The pipeline of `source`, held to `choice`, its JPEG frames decoded
    /// by `decoder` ([`decoder`]), a format GTK does not take converted by
    /// the first of `converters` that can ([`conversion`]), its pictures and
    /// videos turned by `orientation`, saying what happens to `said`. Not
    /// yet playing.
    ///
    /// # Errors
    ///
    /// Where an element is missing or cannot be linked, or a JPEG camera
    /// has no decoder; [`Error::Decoding`] where the decoder's own elements
    /// cannot be made or linked.
    pub fn new(
        source: &gstreamer::Element,
        choice: &Choice,
        decoder: Option<(&'static str, Unit)>,
        converters: &[(&'static [&'static str], Unit)],
        orientation: Orientation,
        said: impl Fn(Happened) + 'static,
    ) -> Result<Rc<Self>, Error> {
        dmadrm::register()?;
        let pipeline = gstreamer::Pipeline::with_name("camera");
        let filter = gstreamer::ElementFactory::make("capsfilter")
            .property("caps", crate::modes::caps(choice))
            .build()?;
        let tee = gstreamer::ElementFactory::make("tee")
            .property("allow-not-linked", true)
            .build()?;
        pipeline.add_many([source, &filter, &tee])?;
        source.link(&filter)?;
        let (decoder, decoding) = if choice.encoding == Encoding::Jpeg {
            let (name, by) = decoder.ok_or(Error::NoDecoder)?;
            (Some(by), jpeg_decoding(choice, name)?)
        } else {
            (None, Vec::new())
        };
        pipeline.add_many(&decoding)?;
        let front = std::iter::once(&filter)
            .chain(&decoding)
            .chain(std::iter::once(&tee));
        gstreamer::Element::link_many(front).map_err(|error| linked(&decoding, error))?;
        refusing(&decoding);
        let fed = fed(choice, &decoding);
        let viewfinder = Viewfinder::built(&pipeline, &tee, &fed, converters)?;
        let codes = codes_branch(&fed)?;
        pipeline.add_many(&codes)?;
        gstreamer::Element::link_many(std::iter::once(&tee).chain(&codes))?;
        let valve = codes
            .first()
            .ok_or(Error::Malformed("codes' branch"))?
            .clone();
        // The camera's caps are the model's, fixed by the capsfilter: no
        // renegotiation can change them. PipeWire's source answers one -- a
        // recording's branch linked to the tee asks for one -- by
        // reconnecting its stream and taking back every buffer, those still
        // held downstream among them, whose memory is gone under them
        // (`pipewiresrc` 1.4, `gst_pipewire_src_negotiate`: "disconnect
        // capture", every buffer removed); the viewfinder and a picture hold
        // the camera's own buffers, not copies. The request stops at the
        // capsfilter's sink pad: a source pad marks itself for
        // renegotiation before its own probes run (`gstpad.c`,
        // `gst_pad_send_event_unchecked`), a sink pad's probes run before
        // the event is sent on (`gst_pad_push_event_unchecked`).
        filter
            .static_pad("sink")
            .ok_or(Error::Malformed("camera's capsfilter"))?
            .add_probe(
                gstreamer::PadProbeType::EVENT_UPSTREAM,
                |_, info| match &info.data {
                    Some(gstreamer::PadProbeData::Event(event))
                        if event.type_() == gstreamer::EventType::Reconfigure =>
                    {
                        gstreamer::PadProbeReturn::Drop
                    }
                    _ => gstreamer::PadProbeReturn::Ok,
                },
            );
        // The last frame that passes the tee is kept for a picture: a
        // reference to the camera's buffer, no copy.
        let latest = Arc::new(Mutex::new(Kept::default()));
        let kept = Arc::clone(&latest);
        tee.static_pad("sink")
            .ok_or(Error::Malformed("camera's tee"))?
            .add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
                kept.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .keep(info.data.as_ref(), Instant::now());
                gstreamer::PadProbeReturn::Ok
            });
        let built = Rc::new(Self {
            graph: pipeline,
            tee,
            viewfinder,
            choice: choice.clone(),
            decoder,
            decoding,
            orientation,
            latest,
            recording: RefCell::new(None),
            valve,
            stills: RefCell::new(Vec::new()),
            said: Box::new(said),
            watch: RefCell::new(None),
            retired: Cell::new(false),
            halted: Arc::new(AtomicBool::new(false)),
            stall: stall_bound(choice.rate),
            stall_check: RefCell::new(None),
            turn: Arc::new(Mutex::new(())),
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

    /// Who decodes the camera's frames: nothing for a raw camera.
    #[must_use]
    pub fn decoder(&self) -> Option<Unit> {
        self.decoder
    }

    /// The way the camera's frames take to the viewfinder, as negotiated,
    /// the window reaching the screen by `drawing`: nothing before the
    /// first frame passed.
    #[must_use]
    pub fn path(&self, drawing: Drawing) -> Option<way::Path> {
        let viewfinder = &self.viewfinder;
        let fed = viewfinder.dmadrm.fed()?;
        let caps = viewfinder.sink.static_pad("sink")?.current_caps()?;
        let (chain, unit) = &viewfinder.conversion;
        let converted = !untouched(chain.last()?)?;
        let sent = match self.choice.encoding {
            Encoding::Raw => self.choice.format.clone().unwrap_or_default(),
            Encoding::Jpeg => "JPEG".to_owned(),
        };
        Some(way::Path {
            sent,
            decoder: self.decoder(),
            fed,
            converter: converted.then_some(*unit),
            shown: shown(&caps)?,
            drawing,
        })
    }

    /// The viewfinder's sink.
    #[must_use]
    pub fn viewfinder(&self) -> &gstreamer::Element {
        &self.viewfinder.sink
    }

    /// The mode the camera is held to.
    #[must_use]
    pub fn choice(&self) -> &Choice {
        &self.choice
    }

    /// The paintable the viewfinder shows.
    #[must_use]
    pub fn paintable(&self) -> gtk::gdk::Paintable {
        self.viewfinder.sink.property("paintable")
    }

    /// Plays the camera, on `GStreamer`'s own thread: the camera's source
    /// may wait for its link within the change. A pipeline that refuses to
    /// play says so on its bus -- its decoder's refusal as the decoder's,
    /// [`Happened::Undecoded`], said first, and the refusal as
    /// [`Happened::Failed`] --; one stopped before its start began does not
    /// start.
    pub fn play(&self) {
        let (halted, turn) = (Arc::clone(&self.halted), Arc::clone(&self.turn));
        self.graph.call_async(move |graph| {
            let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
            if halted.load(Ordering::SeqCst) {
                return;
            }
            if graph.set_state(gstreamer::State::Playing).is_err() {
                let _ = graph.post_message(
                    gstreamer::message::Error::builder(
                        gstreamer::CoreError::StateChange,
                        "the camera's pipeline refused to play",
                    )
                    .src(graph)
                    .build(),
                );
            }
        });
    }

    /// From now on, a camera that sends no frame for its bound
    /// ([`stall_bound`]) is said to have failed ([`Happened::Failed`]):
    /// the window asks it once, as the first frame is shown, so that a
    /// camera that takes its time to start is not taken for one that
    /// stopped.
    pub fn detect_stalls(self: &Rc<Self>) {
        self.check_stall_after(self.stall);
    }

    /// Checks whether the camera still sends frames `after` from now. No
    /// check is due when it is asked: [`Self::detect_stalls`] is asked
    /// once, and a check due takes itself away before it asks again.
    fn check_stall_after(self: &Rc<Self>, after: Duration) {
        // The check holds the pipeline weakly: a pipeline let go of stops,
        // which takes its check away ([`Self::stop`]).
        let due = glib::timeout_add_local_once(
            after,
            glib::clone!(
                #[weak(rename_to = pipeline)]
                self,
                #[upgrade_or]
                (),
                move || pipeline.stall_check_due()
            ),
        );
        self.stall_check.replace(Some(due));
    }

    /// The check is due: a frame within the bound checks again a bound
    /// after it; a camera silent for the bound has failed. A camera given
    /// up has no check due ([`Self::stop_detecting_stalls`]).
    fn stall_check_due(self: &Rc<Self>) {
        // The source that ran is gone with its run.
        self.stall_check.take();
        let quiet = self
            .latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .arrived
            .map_or(self.stall, |arrived| arrived.elapsed());
        if quiet < self.stall {
            self.check_stall_after(self.stall.saturating_sub(quiet));
        } else {
            (self.said)(Happened::Failed(stalled(self.stall)));
        }
    }

    /// Takes the stall check away: a camera given up -- its video
    /// finishing within [`FINISHING`] -- or stopped fails no more.
    fn stop_detecting_stalls(&self) {
        if let Some(due) = self.stall_check.take() {
            due.remove();
        }
    }

    /// Whether `message` is one of the decoder's elements'.
    fn decodes(&self, message: &gstreamer::Message) -> bool {
        self.decoding
            .iter()
            .any(|element| message.src() == Some(element.upcast_ref::<gstreamer::Object>()))
    }

    /// Gives the camera up: at once where no video is recorded, and once the
    /// video is finished -- [`FINISHING`] at most -- where one is.
    pub fn retire(self: &Rc<Self>) {
        self.retired.set(true);
        self.stop_detecting_stalls();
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
        // The camera's last frame goes back to it while its stream is
        // there to take it, and no frame is kept after: `pipewiresrc` frees
        // its stream's buffers as it stops.
        {
            let mut kept = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
            kept.stopped = true;
            kept.frame = None;
        }
        self.stop_detecting_stalls();
        // A picture being written holds the camera's frame too.
        for still in self.stills.take() {
            let _ = still.graph.set_state(gstreamer::State::Null);
            let cut = glib::Error::new(
                gstreamer::ResourceError::Write,
                "the picture was cut off: its camera was given up before it was written",
            );
            (self.said)(Happened::Unphotographed(still.path, cut));
        }
        self.halt();
        self.watch.take();
    }

    /// Stops the camera on `GStreamer`'s thread, after a start under way:
    /// a source still waiting for its link within its start holds the
    /// pipeline's state, and the window does not wait for it.
    fn halt(&self) {
        self.halted.store(true, Ordering::SeqCst);
        let turn = Arc::clone(&self.turn);
        self.graph.call_async(move |graph| {
            let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = graph.set_state(gstreamer::State::Null);
        });
    }

    /// Writes the last frame the camera sent the viewfinder to `path`, a
    /// file that exists and is empty, encoded as `picture` says;
    /// [`Happened::Photographed`] says when it is written.
    ///
    /// # Errors
    ///
    /// Where no frame was sent yet, or the encoder cannot be built.
    pub fn photograph(self: &Rc<Self>, path: &Path, picture: Picture) -> Result<(), Error> {
        let buffer = self
            .latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .frame
            .clone()
            .ok_or(Error::NoFrame)?;
        let caps = self
            .tee
            .static_pad("sink")
            .and_then(|pad| pad.current_caps())
            .ok_or(Error::NoFrame)?;
        let sample = gstreamer::Sample::builder()
            .buffer(&buffer)
            .caps(&caps)
            .build();
        let still = gstreamer::Pipeline::with_name("picture");
        let source = gstreamer::ElementFactory::make("appsrc")
            .property("caps", &caps)
            .property_from_str("format", "time")
            .build()?;
        let encoder = picture_encoder(picture)?;
        let file = gstreamer::ElementFactory::make("filesink")
            .property("location", path)
            .build()?;
        let mut chain = vec![source.clone()];
        chain.extend(captured(&caps, self.orientation)?);
        chain.extend([encoder, file]);
        still.add_many(&chain)?;
        gstreamer::Element::link_many(&chain)?;
        let written = Capture {
            path: path.to_owned(),
            media_type: picture.media_type,
        };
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
    /// with the sound of `microphone` where there is one, in `video`'s
    /// profile; [`Self::stop_recording`] ends it and [`Happened::Recorded`]
    /// says when it is finished.
    ///
    /// # Errors
    ///
    /// Where a video is recorded already, an element cannot be built, or
    /// the branch cannot start.
    pub fn record(
        &self,
        path: &Path,
        microphone: Option<gstreamer::Element>,
        video: &Video,
    ) -> Result<(), Error> {
        if self.recording.borrow().is_some() {
            return Err(Error::Recording);
        }
        let caps = self
            .tee
            .static_pad("sink")
            .and_then(|pad| pad.current_caps())
            .ok_or(Error::NoFrame)?;
        let (bin, ghost) = branch(
            path,
            microphone.as_ref(),
            video,
            captured(&caps, self.orientation)?,
        )?;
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
            .as_ref()
            .map_or(Ok(gstreamer::StateChangeSuccess::Success), |microphone| {
                microphone.set_state(gstreamer::State::Ready)
            })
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
            media_type: video.format.media_type(),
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
                if let Some(microphone) = &recording.microphone {
                    microphone.send_event(gstreamer::event::Eos::new());
                }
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

    /// Reads QR codes from the camera's frames while `on` -- the codes'
    /// branch's valve opened -- and stops where it is not; each code read
    /// is said as [`Happened::Code`].
    pub fn read_codes(&self, on: bool) {
        self.valve.set_property("drop", !on);
    }

    /// Whether QR codes are read.
    #[must_use]
    pub fn is_reading_codes(&self) -> bool {
        !self.valve.property::<bool>("drop")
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
            .map(|recording| Capture {
                path: recording.path.clone(),
                media_type: recording.media_type,
            });
        let named = |name: &str| {
            message
                .structure()
                .is_some_and(|structure| structure.name() == name)
        };
        match (message.view(), recording) {
            (gstreamer::MessageView::Application(_), None)
                if named(CODE) && !self.retired.get() =>
            {
                let payload = message
                    .structure()
                    .and_then(|structure| structure.get::<glib::Bytes>(PAYLOAD).ok());
                if let Some(payload) = payload {
                    (self.said)(Happened::Code(payload.to_vec()));
                }
            }
            (gstreamer::MessageView::Application(application), Some(written))
                if application
                    .structure()
                    .is_some_and(|structure| structure.name() == RECORDED) =>
            {
                self.finish(&written.path.clone(), Happened::Recorded(written));
            }
            // An error of the recording's branch ends the recording.
            (gstreamer::MessageView::Error(error), Some(written)) => {
                self.finish(
                    &written.path.clone(),
                    Happened::Unrecorded(written.path, error.error()),
                );
            }
            // One of the camera's ends the stream, and so does the camera's
            // end of stream: its node is gone. A branch taken away still
            // posts what its threads met on their way out, from an element
            // no longer in the pipeline, and a camera given up says nothing
            // more: the recording's failure is said once.
            (gstreamer::MessageView::Error(error), None)
                if within(self.graph.upcast_ref()) && !self.retired.get() =>
            {
                (self.said)(if self.decodes(message) {
                    Happened::Undecoded(error.error())
                } else {
                    Happened::Failed(error.error())
                });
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

/// How long a camera of `rate` may send no frame once it streams before
/// it is said to have stopped: [`STALL_PERIODS`] of its frame periods, and
/// [`STALL_FLOOR`] at least.
#[must_use]
pub fn stall_bound(rate: Rate) -> Duration {
    // A rate of no frames, which [`Rate::new`] makes none of, has no
    // period: the floor is its bound.
    Duration::from_secs(u64::from(rate.denominator))
        .checked_div(rate.numerator)
        .map_or(STALL_FLOOR, |period| {
            period.saturating_mul(STALL_PERIODS).max(STALL_FLOOR)
        })
}

/// The failure of a camera from which no frame came for `bound`: none
/// passed the tee, whose branches each begin with a valve or a queue that
/// drops, so that only the camera, or its decoder, holds frames back.
fn stalled(bound: Duration) -> glib::Error {
    glib::Error::new(
        gstreamer::StreamError::Failed,
        &format!(
            "the camera's stream stopped: no frame came for {} s",
            bound.as_millis().div_ceil(1000)
        ),
    )
}

/// The branch that records a video to `path` with the sound of
/// `microphone`, where there is one, in `video`'s profile, its frames
/// brought to the encoder by `captured` ([`captured`]), and the pad the
/// tee feeds it on: built, not yet in the pipeline.
fn branch(
    path: &Path,
    microphone: Option<&gstreamer::Element>,
    video: &Video,
    captured: Vec<gstreamer::Element>,
) -> Result<(gstreamer::Bin, gstreamer::GhostPad), Error> {
    let bin = gstreamer::Bin::with_name("recording");
    // A branch that cannot keep up -- an encoder too slow, a microphone
    // that sends nothing -- drops frames of its own, and never holds
    // the viewfinder.
    let queue = gstreamer::ElementFactory::make("queue")
        .property_from_str("leaky", "downstream")
        .build()?;
    let encoder = video_encoder(video)?;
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
    let mut frames = vec![queue.clone()];
    frames.extend(captured);
    frames.extend([encoder, buffered, muxer.clone(), file.clone()]);
    bin.add_many(&frames)?;
    gstreamer::Element::link_many(&frames)?;
    if let Some(microphone) = microphone {
        let sound = gstreamer::ElementFactory::make("audioconvert").build()?;
        let resample = gstreamer::ElementFactory::make("audioresample").build()?;
        let opus = gstreamer::ElementFactory::make(video.audio_encoder).build()?;
        let sounded = gstreamer::ElementFactory::make("queue").build()?;
        bin.add_many([microphone, &sound, &resample, &opus, &sounded])?;
        gstreamer::Element::link_many([microphone, &sound, &resample, &opus, &sounded, &muxer])?;
    }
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

/// The branch that reads QR codes from frames under `fed` ([`fed`]), in
/// the order it is linked from the tee: a valve, closed but while codes are
/// read -- closed, it still hands on the stream's sticky events, its end
/// among them, without which the pipeline, waiting for every sink's end,
/// would never say the camera's stream ended; a queue that keeps one frame
/// and drops the rest; at most [`READINGS`] frames a second; the
/// [`downloader`] where the frames lie in another memory than the
/// system's, behind the valve and the rate, so that no frame is brought to
/// system memory but one read; the frame's luminance; and a sink,
/// [`CODES`], that hands each frame to [`read_frame`] on the queue's
/// thread. The camera is never asked to negotiate again by it: the caps
/// filter drops every such request ([`Pipeline::new`]).
fn codes_branch(fed: &gstreamer::CapsRef) -> Result<Vec<gstreamer::Element>, Error> {
    let valve = gstreamer::ElementFactory::make("valve")
        .property("drop", true)
        .property_from_str("drop-mode", "forward-sticky-events")
        .build()?;
    let queue = gstreamer::ElementFactory::make("queue")
        .property_from_str("leaky", "downstream")
        .property("max-size-buffers", 1_u32)
        .property("max-size-bytes", 0_u32)
        .property("max-size-time", 0_u64)
        .build()?;
    let rate = gstreamer::ElementFactory::make("videorate")
        .property("drop-only", true)
        .property("max-rate", READINGS)
        .build()?;
    let mut branch = vec![valve, queue, rate];
    if let Some(name) = downloader(fed) {
        branch.push(gstreamer::ElementFactory::make(name).build()?);
    }
    let convert = gstreamer::ElementFactory::make("videoconvert").build()?;
    let luminance = gstreamer::ElementFactory::make("capsfilter")
        .property(
            "caps",
            gstreamer::Caps::builder("video/x-raw")
                .field("format", "GRAY8")
                .build(),
        )
        .build()?;
    let sink = gstreamer::ElementFactory::make("fakesink")
        .name(CODES)
        .property("signal-handoffs", true)
        .property("sync", false)
        .property("async", false)
        .build()?;
    sink.connect("handoff", false, |values| {
        handed(values);
        None
    });
    branch.extend([convert, luminance, sink]);
    Ok(branch)
}

/// What the codes' sink hands over with each frame, its `handoff`: the
/// sink, the frame and the pad it arrived at, each read where it is
/// there.
pub fn handed(values: &[glib::Value]) {
    let sink = values
        .first()
        .and_then(|value| value.get::<gstreamer::Element>().ok());
    let buffer = values
        .get(1)
        .and_then(|value| value.get::<gstreamer::Buffer>().ok());
    let pad = values
        .get(2)
        .and_then(|value| value.get::<gstreamer::Pad>().ok());
    if let (Some(sink), Some(buffer), Some(pad)) = (sink, buffer, pad) {
        read_frame(&sink, &buffer, &pad);
    }
}

/// Reads the QR codes in `buffer`, a frame of luminance alone arriving at
/// `sink`'s `pad`, and posts each one read on `sink`'s bus. A frame that
/// cannot be read as the pad's caps say is passed over.
fn read_frame(sink: &gstreamer::Element, buffer: &gstreamer::BufferRef, pad: &gstreamer::Pad) {
    let size = pad.current_caps().and_then(|caps| {
        let structure = caps.structure(0)?;
        let width = usize::try_from(structure.get::<i32>("width").ok()?).ok()?;
        let height = usize::try_from(structure.get::<i32>("height").ok()?).ok()?;
        Some((width, height))
    });
    let (Some((width, height)), Ok(map)) = (size, buffer.map_readable()) else {
        return;
    };
    // GStreamer's rows of GRAY8 start at multiples of four bytes. The
    // frame is always `videoconvert`'s own, in system memory: the tee
    // carries the camera's or its decoder's format, which is never GRAY8,
    // so no frame with rows of another stride passes through it.
    let stride = width.next_multiple_of(4);
    let Ok(image) = atomos_qr::Grey::new(width, height, stride, map.as_slice()) else {
        return;
    };
    for code in atomos_qr::read(&image).into_iter().flatten() {
        let found = gstreamer::Structure::builder(CODE)
            .field(PAYLOAD, glib::Bytes::from_owned(code.payload))
            .build();
        let _ = sink.post_message(
            gstreamer::message::Application::builder(found)
                .src(sink)
                .build(),
        );
    }
}

/// The encoder of a picture as `picture` says: a JPEG's quality and
/// transform where it has them.
fn picture_encoder(picture: Picture) -> Result<gstreamer::Element, glib::BoolError> {
    let builder = gstreamer::ElementFactory::make(picture.encoder);
    if picture.transform.is_empty() {
        return builder.build();
    }
    builder
        .property("quality", i32::try_from(picture.quality).unwrap_or(100))
        .property_from_str("idct-method", picture.transform)
        .build()
}

/// The encoder of a video's picture as `video` says: VP9 in its real-time
/// mode (measurement 0164) on the profile's threads, or SVT-AV1 at the
/// fastest preset its version runs (measurement 0185), at the profile's
/// bit rate and distance of key frames.
fn video_encoder(video: &Video) -> Result<gstreamer::Element, glib::BoolError> {
    let threads = i32::try_from(video.threads).unwrap_or(1);
    let distance = i32::try_from(video.keyframe_distance).unwrap_or(i32::MAX);
    let builder = gstreamer::ElementFactory::make(video.format.encoder());
    match video.format {
        VideoFormat::Vp9 => builder
            .property("deadline", 1_i64)
            .property("cpu-used", 8_i32)
            .property("row-mt", true)
            .property("threads", threads)
            .property(
                "target-bitrate",
                i32::try_from(video.bitrate).unwrap_or(i32::MAX),
            )
            .property("keyframe-max-dist", distance)
            .build(),
        VideoFormat::Av1 => builder
            .property("preset", profile::AV1_PRESET)
            // In kilobits, at most the encoder's 100 megabits; its
            // threads are its own (its `logical-processors` is deprecated).
            .property("target-bitrate", video.bitrate.div_ceil(1000).min(100_000))
            .property("intra-period-length", distance)
            .build(),
    }
}

/// The element that downloads frames under `caps` to system memory, where
/// one is needed: none for system memory's caps, which a camera's DMA-BUF
/// in the plain layout has too, whatever meta they carry, and VA-API's
/// post-processor (`vapostproc`) for caps of another memory -- a DMA-BUF's
/// or VA's own, the graphics processor's decoder's frames, in a layout of
/// the graphics processor's that only it reads.
#[must_use]
pub fn downloader(caps: &gstreamer::CapsRef) -> Option<&'static str> {
    let foreign = caps.iter_with_features().any(|(_, features)| {
        features.iter().any(|feature| {
            feature.starts_with("memory:")
                && feature != gstreamer::CAPS_FEATURE_MEMORY_SYSTEM_MEMORY
        })
    });
    foreign.then_some("vapostproc")
}

/// The elements that bring a capture's frames, under `caps`, to system
/// memory and turn them by `orientation`: [`downloader`]'s step where one
/// is needed, a conversion where the encoder takes another format, and the
/// turn.
///
/// # Errors
///
/// Where an element is missing: `vapostproc` for the graphics processor's
/// frames where the machine has no VA plugin.
pub fn captured(
    caps: &gstreamer::CapsRef,
    orientation: Orientation,
) -> Result<Vec<gstreamer::Element>, Error> {
    let mut elements = Vec::new();
    if let Some(name) = downloader(caps) {
        elements.push(gstreamer::ElementFactory::make(name).build()?);
    }
    elements.push(gstreamer::ElementFactory::make("videoconvert").build()?);
    elements.push(
        gstreamer::ElementFactory::make("videoflip")
            .property_from_str("video-direction", orientation.word())
            .build()?,
    );
    Ok(elements)
}

/// What the viewfinder's sink receives under the `caps` it negotiated: a
/// DMA-BUF in its DRM format, a texture of the graphics processor's or
/// system memory in its format; nothing for caps that name no format.
#[must_use]
pub fn shown(caps: &gstreamer::CapsRef) -> Option<Shown> {
    if let Some(format) = dmadrm::drm_format(caps) {
        return Some(Shown::Dmabuf(format));
    }
    let format = caps.structure(0)?.get::<String>("format").ok()?;
    let texture = caps
        .features(0)
        .is_some_and(|features| features.contains(GL_MEMORY));
    Some(if texture {
        Shown::Texture(format)
    } else {
        Shown::System(format)
    })
}

/// Whether the base transform `element` passes its frames on untouched;
/// nothing for an element that is no base transform.
fn untouched(element: &gstreamer::Element) -> Option<bool> {
    Some(
        element
            .dynamic_cast_ref::<gstreamer_base::BaseTransform>()?
            .is_passthrough(),
    )
}

/// The priority the journal is told `path` at: information for a way the
/// processor does not work on, a notice where it does -- a way better
/// hardware or a better format would spare.
#[must_use]
pub fn priority(path: &way::Path) -> Priority {
    if path.uses_processor() {
        Priority::Notice
    } else {
        Priority::Info
    }
}

/// The decoder of a camera held to `choice`: nothing for raw frames, and
/// for JPEG the first of `decoders` `GStreamer` has.
#[must_use]
pub fn decoder(choice: &Choice, decoders: &[(&'static str, Unit)]) -> Option<(&'static str, Unit)> {
    if choice.encoding != Encoding::Jpeg {
        return None;
    }
    decoders
        .iter()
        .copied()
        .find(|(name, _)| gstreamer::ElementFactory::find(name).is_some())
}

/// The viewfinder's branch: `queue ! atomoscameradmadrm ! converter !
/// gtk4paintablesink`, the converter the graphics processor's where GTK
/// takes the camera's format from no system memory and one can
/// ([`conversion`]), the processor's `videoconvert` otherwise -- one or
/// the other: a `videoconvert` after the graphics processor's would let
/// that pass its frames on untouched and convert them itself.
#[derive(Debug)]
struct Viewfinder {
    /// The element of the program's own, which hands GTK a DMA-BUF as one.
    dmadrm: DmaDrm,
    /// The converter's elements, and whose they are: untouched frames,
    /// unless GTK takes them in no format they come in.
    conversion: (Vec<gstreamer::Element>, Unit),
    /// The sink.
    sink: gstreamer::Element,
}

impl Viewfinder {
    /// The viewfinder's branch from `tee`, in `pipeline`, fed frames under
    /// `fed` ([`fed`]), with the first of `converters` that can.
    fn built(
        pipeline: &gstreamer::Pipeline,
        tee: &gstreamer::Element,
        fed: &gstreamer::CapsRef,
        converters: &[(&'static [&'static str], Unit)],
    ) -> Result<Self, Error> {
        let queue = gstreamer::ElementFactory::make("queue")
            .property_from_str("leaky", "downstream")
            .property("max-size-buffers", 2_u32)
            .build()?;
        let dmadrm = DmaDrm::new();
        // A picture is the tee's last frame (`Kept`): the sink keeps none
        // of the camera's buffers besides the one it shows.
        let sink = gstreamer::ElementFactory::make("gtk4paintablesink")
            .name("viewfinder")
            .property("enable-last-sample", false)
            .build()?;
        // GTK's sink knows once it is ready what it takes: DMA-BUFs in the
        // formats GTK imports, and GL memory only where GTK draws with GL.
        sink.set_state(gstreamer::State::Ready)?;
        let takes = sink
            .static_pad("sink")
            .map(|pad| pad.query_caps(None))
            .ok_or(Error::Malformed("viewfinder's sink"));
        sink.set_state(gstreamer::State::Null)?;
        let takes = takes?;
        // A converter whose elements cannot be made leaves the frames to
        // the processor's, as a decoder that cannot be made does.
        let (converting, unit) = match conversion(converters, fed, &takes, templates).and_then(made)
        {
            Some(chosen) => chosen,
            None => (
                vec![gstreamer::ElementFactory::make("videoconvert").build()?],
                Unit::Processor,
            ),
        };
        let mut branch = vec![queue, dmadrm.clone().upcast()];
        branch.extend(converting.iter().cloned());
        branch.push(sink.clone());
        pipeline.add_many(&branch)?;
        gstreamer::Element::link_many(std::iter::once(tee).chain(&branch))?;
        Ok(Self {
            dmadrm,
            conversion: (converting, unit),
            sink,
        })
    }
}

/// The caps of the frames the viewfinder's branch of a camera held to
/// `choice` is fed: the camera's, or those its JPEG `decoding`'s last
/// element can hand on.
fn fed(choice: &Choice, decoding: &[gstreamer::Element]) -> gstreamer::Caps {
    decoding
        .last()
        .and_then(|decoder| decoder.static_pad("src"))
        .map_or_else(|| crate::modes::caps(choice), |pad| pad.pad_template_caps())
}

/// The failure to link a camera's front -- its caps filter, its JPEG
/// `decoding`, the tee -- `error`: the decoder's own where there is one.
fn linked(decoding: &[gstreamer::Element], error: glib::BoolError) -> Error {
    if decoding.is_empty() {
        Error::Built(error)
    } else {
        Error::decoding(error)
    }
}

/// Has the decoder of `decoding` say, as its own failure, caps of the
/// camera's it refuses: a VA driver that does not decode the camera's
/// sampling refuses them, and the refusal would otherwise end the stream
/// as the camera's (`not-negotiated`), not the decoder's. Every refusal
/// is an answer to an accept-caps query on the decoder's sink pad --
/// the caps filter before it asks before it hands the caps on, and a pad
/// asks itself before it takes a caps event -- seen once answered.
fn refusing(decoding: &[gstreamer::Element]) {
    if let Some(pad) = decoding
        .last()
        .and_then(|decoder| decoder.static_pad("sink"))
    {
        pad.add_probe(
            gstreamer::PadProbeType::QUERY_DOWNSTREAM | gstreamer::PadProbeType::PULL,
            |pad, info| {
                if let Some(gstreamer::PadProbeData::Query(query)) = &info.data
                    && let gstreamer::QueryView::AcceptCaps(accepting) = query.view()
                    && !accepting.result()
                    && let Some(decoder) = pad.parent_element()
                {
                    let _ = decoder.post_message(
                        gstreamer::message::Error::builder(
                            gstreamer::CoreError::Negotiation,
                            "the decoder takes not the camera's frames",
                        )
                        .src(&decoder)
                        .build(),
                    );
                }
                gstreamer::PadProbeReturn::Ok
            },
        );
    }
}

/// The graphics processor's converter of frames under `fed` for a sink
/// that `takes`: none where the sink takes the frames from system memory
/// as they are; otherwise the first of `converters` whose every element
/// `templates` -- each factory's sink and source pad templates -- finds,
/// whose first element takes the frames, and whose last hands over what
/// the sink takes of a converted frame. A DMA-BUF passed on untouched does
/// not count for that: `vapostproc` hands over a DMA-BUF or system memory,
/// `glcolorconvert` a texture, which the sink takes only where GTK draws
/// with GL. Nothing where none can: the processor converts
/// (`videoconvert`).
pub fn conversion(
    converters: &[(&'static [&'static str], Unit)],
    fed: &gstreamer::CapsRef,
    takes: &gstreamer::CapsRef,
    templates: impl Fn(&str) -> Option<(gstreamer::Caps, gstreamer::Caps)>,
) -> Option<(&'static [&'static str], Unit)> {
    if fed.is_subset(takes) {
        return None;
    }
    let mut converted = gstreamer::Caps::new_empty();
    for (structure, features) in takes.iter_with_features() {
        if !features.contains(dmadrm::DMABUF) {
            converted
                .make_mut()
                .append_structure_full(structure.to_owned(), Some(features.to_owned()));
        }
    }
    converters.iter().copied().find(|(chain, _)| {
        let found = chain
            .iter()
            .map(|name| templates(name))
            .collect::<Option<Vec<_>>>();
        found.is_some_and(|found| {
            found
                .first()
                .is_some_and(|(sink, _)| sink.can_intersect(fed))
                && found
                    .last()
                    .is_some_and(|(_, source)| source.can_intersect(&converted))
        })
    })
}

/// The elements of a converter's `chain`, with the unit it converts on;
/// none where one of them cannot be made.
fn made((chain, unit): (&[&str], Unit)) -> Option<(Vec<gstreamer::Element>, Unit)> {
    chain
        .iter()
        .map(|name| gstreamer::ElementFactory::make(name).build().ok())
        .collect::<Option<Vec<_>>>()
        .map(|elements| (elements, unit))
}

/// The sink and source pad templates of the factory `name`, where
/// `GStreamer` has it.
fn templates(name: &str) -> Option<(gstreamer::Caps, gstreamer::Caps)> {
    let factory = gstreamer::ElementFactory::find(name)?;
    let template = |direction| {
        factory
            .static_pad_templates()
            .iter()
            .find(|template| template.direction() == direction)
            .map(gstreamer::StaticPadTemplate::caps)
    };
    Some((
        template(gstreamer::PadDirection::Sink)?,
        template(gstreamer::PadDirection::Src)?,
    ))
}

/// The elements that decode the JPEG frames of a camera held to `choice`
/// by the decoder `name`: the decoder, failing the stream after
/// [`DECODING_ERRORS`] frames in a row it could not decode, after
/// `jpegparse` where it needs it ([`needs_parser`]).
///
/// # Errors
///
/// [`Error::Decoding`] where an element is missing; where the decoder has
/// no sink pad.
fn jpeg_decoding(choice: &Choice, name: &str) -> Result<Vec<gstreamer::Element>, Error> {
    let decoder = gstreamer::ElementFactory::make(name)
        .build()
        .map_err(Error::decoding)?;
    if decoder.has_property_with_type("max-errors", i32::static_type()) {
        decoder.set_property("max-errors", DECODING_ERRORS);
    }
    let taken = decoder
        .static_pad("sink")
        .ok_or(Error::Malformed("camera's decoder"))?
        .pad_template_caps();
    let mut decoding = Vec::with_capacity(2);
    if needs_parser(&crate::modes::caps(choice), &taken) {
        decoding.push(
            gstreamer::ElementFactory::make("jpegparse")
                .build()
                .map_err(Error::decoding)?,
        );
    }
    decoding.push(decoder);
    Ok(decoding)
}

/// Whether a decoder whose sink pad takes `taken` needs `jpegparse` before
/// it for a camera that sends `sent`: where it asks for what only the
/// frames' headers say -- VA-API's `vajpegdec` asks for `sof-marker`,
/// `colorspace` and `sampling`, which a camera's caps do not name -- and
/// not where it takes any JPEG (`jpegdec`). `jpegparse` is of the plugin
/// set VA-API's decoders are of.
#[must_use]
pub fn needs_parser(sent: &gstreamer::CapsRef, taken: &gstreamer::CapsRef) -> bool {
    !sent.is_subset(taken)
}

/// The turn `gtk4paintablesink`'s paintable draws a frame in for
/// `orientation`, by its value's nick: the counter-clockwise correction of
/// the mounting is a clockwise turn of the rest of the circle, and the
/// paintable mirrors before it turns (`paintable/imp.rs`, its snapshot,
/// gst-plugins-rs 0.13.5).
#[must_use]
pub const fn drawn(orientation: Orientation) -> &'static str {
    match (orientation.rotation, orientation.mirrored) {
        (Rotation::Upright, false) => "rotate-0",
        (Rotation::Quarter, false) => "rotate-270",
        (Rotation::Half, false) => "rotate-180",
        (Rotation::ThreeQuarters, false) => "rotate-90",
        (Rotation::Upright, true) => "flip-rotate-0",
        (Rotation::Quarter, true) => "flip-rotate-90",
        (Rotation::Half, true) => "flip-rotate-180",
        (Rotation::ThreeQuarters, true) => "flip-rotate-270",
    }
}

/// Has the viewfinder's `paintable` draw its frames turned by
/// `orientation` ([`drawn`]): a transform GTK applies on the graphics
/// processor, which `GtkGraphicsOffload` hands the compositor as the
/// buffer's own transform (GTK 4.18 offloads every dihedral one).
///
/// # Errors
///
/// Where the paintable has no orientation of the sink's, or not the one
/// asked.
pub fn orient(paintable: &gtk::gdk::Paintable, orientation: Orientation) -> Result<(), Error> {
    let turn = drawn(orientation);
    let class = paintable
        .find_property("orientation")
        .and_then(|spec| glib::EnumClass::with_type(spec.value_type()))
        .ok_or(Error::Unturned(turn))?;
    // The nick's spelling is the derive's of upstream's names, `Rotate90`
    // and `FlipRotate90`: compared without its dashes.
    let wanted = turn.replace('-', "");
    let value = class
        .values()
        .iter()
        .find(|value| value.nick().replace('-', "") == wanted)
        .and_then(|value| class.to_value(value.value()))
        .ok_or(Error::Unturned(turn))?;
    paintable.set_property_from_value("orientation", &value);
    Ok(())
}

/// What a picture's pipeline says: its end of stream -- the file is
/// written -- or its failure. Either ends it, and its watch with it.
fn still_message(
    pipeline: &Pipeline,
    still: &gstreamer::Pipeline,
    written: &Capture,
    message: &gstreamer::Message,
) {
    let happened = match message.view() {
        gstreamer::MessageView::Eos(_) => Happened::Photographed(written.clone()),
        gstreamer::MessageView::Error(error) => {
            Happened::Unphotographed(written.path.clone(), error.error())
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

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use atomos_camera_model::mode::{Choice, Encoding, Rate};
    use atomos_camera_model::orientation::{Orientation, Rotation};
    use atomos_camera_model::path::{self as way, CONVERTERS, Drawing, Memory, Shown, Unit};
    use atomos_journal::Priority;
    use gstreamer::prelude::*;

    use super::{
        Error, Kept, STALL_FLOOR, captured, codes_branch, conversion, decoder, downloader, drawn,
        linked, made, needs_parser, orient, priority, shown, stall_bound, stalled,
    };

    /// The caps `written` in `GStreamer`'s own notation.
    fn caps(written: &str) -> gstreamer::Caps {
        if let Err(error) = gstreamer::init() {
            panic!("GStreamer does not start: {}", atomos_error::said(&error));
        }
        written
            .parse()
            .unwrap_or_else(|error| panic!("{written} is no caps: {}", atomos_error::said(&error)))
    }

    /// The tee's frames are kept for a picture while the camera runs, the
    /// last one alone and when it came, and none once it stopped.
    #[test]
    fn the_last_frame_is_kept_until_the_camera_stops() {
        let _ = caps("video/x-raw");
        let first = gstreamer::Buffer::with_size(1)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let last = gstreamer::Buffer::with_size(2)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let start = Instant::now();
        let later = start + STALL_FLOOR;
        let mut kept = Kept::default();
        kept.keep(None, start);
        assert!(kept.frame.is_none());
        assert_eq!(kept.arrived, None);
        kept.keep(Some(&gstreamer::PadProbeData::Buffer(first)), start);
        kept.keep(Some(&gstreamer::PadProbeData::Buffer(last)), later);
        assert_eq!(kept.frame.as_ref().map(|frame| frame.size()), Some(2));
        assert_eq!(kept.arrived, Some(later));
        let mut stopped = Kept {
            stopped: true,
            frame: None,
            arrived: Some(start),
        };
        let late = gstreamer::Buffer::with_size(3)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        stopped.keep(Some(&gstreamer::PadProbeData::Buffer(late)), later);
        assert!(stopped.frame.is_none());
        assert_eq!(stopped.arrived, Some(start));
    }

    /// Boundary values of the stall's bound: the floor holds for every
    /// camera of at least 5 frames a second, 25 frame periods above it --
    /// at 5 a second exactly the floor --, and a rate of no frames, which
    /// no mode has, is held to the floor.
    #[test]
    fn a_camera_stalls_after_its_frame_periods_and_never_before_the_floor() {
        let rate = |numerator, denominator| Rate {
            numerator,
            denominator,
        };
        assert_eq!(stall_bound(rate(30, 1)), STALL_FLOOR);
        assert_eq!(stall_bound(rate(60_000, 1001)), STALL_FLOOR);
        assert_eq!(stall_bound(rate(5, 1)), STALL_FLOOR);
        assert_eq!(stall_bound(rate(4, 1)), Duration::from_millis(6250));
        assert_eq!(stall_bound(rate(1, 2)), Duration::from_secs(50));
        assert_eq!(stall_bound(rate(0, 1)), STALL_FLOOR);
        assert_eq!(
            stalled(Duration::from_millis(6250)).message(),
            "the camera's stream stopped: no frame came for 7 s"
        );
        assert!(stalled(STALL_FLOOR).matches(gstreamer::StreamError::Failed));
    }

    /// A paintable that is not the viewfinder sink's has no orientation to
    /// be drawn in: the turn asked is named in the failure.
    #[test]
    fn a_paintable_without_an_orientation_is_not_turned() {
        let paintable = gtk::gdk::Paintable::new_empty(4, 3);
        let turned = Orientation {
            rotation: Rotation::Quarter,
            mirrored: true,
        };
        assert!(matches!(
            orient(&paintable, turned),
            Err(Error::Unturned("flip-rotate-90"))
        ));
    }

    #[test]
    fn each_orientation_is_drawn_as_the_paintable_turns_after_its_mirror() {
        let table: Vec<(u32, bool, &str)> = [false, true]
            .into_iter()
            .flat_map(|mirrored| {
                Rotation::ALL.map(|rotation| {
                    (
                        rotation.degrees(),
                        mirrored,
                        drawn(Orientation { rotation, mirrored }),
                    )
                })
            })
            .collect();
        assert_eq!(
            table,
            [
                (0, false, "rotate-0"),
                (90, false, "rotate-270"),
                (180, false, "rotate-180"),
                (270, false, "rotate-90"),
                (0, true, "flip-rotate-0"),
                (90, true, "flip-rotate-90"),
                (180, true, "flip-rotate-180"),
                (270, true, "flip-rotate-270"),
            ]
        );
    }

    #[test]
    fn frames_of_another_memory_alone_are_brought_to_system_memory() {
        for system in [
            "video/x-raw, format=(string)YUY2",
            "video/x-raw(memory:SystemMemory), format=(string)NV12",
            "video/x-raw(memory:SystemMemory, meta:GstVideoOverlayComposition), format=(string)BGRx",
        ] {
            assert_eq!(downloader(&caps(system)), None, "{system}");
        }
        for foreign in [
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)NV12:0x0100000000000002",
            "video/x-raw(memory:VAMemory), format=(string)NV12",
            "video/x-raw(memory:VAMemory, meta:GstVideoOverlayComposition), format=(string)NV12",
        ] {
            assert_eq!(downloader(&caps(foreign)), Some("vapostproc"), "{foreign}");
        }
    }

    #[test]
    fn a_capture_s_frames_are_converted_and_turned_and_fetched_from_the_graphics_processor_where_needed()
     {
        let turned = Orientation {
            rotation: Rotation::Half,
            mirrored: false,
        };
        let names = |elements: &[gstreamer::Element]| -> Vec<String> {
            elements
                .iter()
                .filter_map(|element| element.factory().map(|factory| factory.name().to_string()))
                .collect()
        };
        let plain = captured(&caps("video/x-raw, format=(string)YUY2"), turned)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(names(&plain), ["videoconvert", "videoflip"]);
        assert_eq!(
            plain[1].property::<gstreamer_video::VideoOrientationMethod>("video-direction"),
            gstreamer_video::VideoOrientationMethod::_180
        );
        // The graphics processor's frames need VA's post-processor, which
        // only a machine with a VA driver has.
        let tiled = caps("video/x-raw(memory:VAMemory), format=(string)NV12");
        match (
            captured(&tiled, turned),
            gstreamer::ElementFactory::find("vapostproc"),
        ) {
            (Ok(elements), Some(_)) => {
                assert_eq!(
                    names(&elements),
                    ["vapostproc", "videoconvert", "videoflip"]
                );
            }
            (Err(Error::Built(_)), None) => {}
            (result, factory) => panic!("{result:?} with vapostproc {factory:?}"),
        }
    }

    /// The codes' branch reads frames in system memory as they come, and
    /// brings the graphics processor's to it behind its valve and its
    /// rate alone, by VA's post-processor, which only a machine with a VA
    /// driver has.
    #[test]
    fn the_codes_branch_downloads_behind_its_valve_and_only_another_memory() {
        let names = |elements: &[gstreamer::Element]| -> Vec<String> {
            elements
                .iter()
                .filter_map(|element| element.factory().map(|factory| factory.name().to_string()))
                .collect()
        };
        let plain = codes_branch(&caps("video/x-raw, format=(string)YUY2"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            names(&plain),
            [
                "valve",
                "queue",
                "videorate",
                "videoconvert",
                "capsfilter",
                "fakesink"
            ]
        );
        assert!(plain[0].property::<bool>("drop"));
        let decoded = caps("video/x-raw(memory:VAMemory), format=(string)NV12");
        match (
            codes_branch(&decoded),
            gstreamer::ElementFactory::find("vapostproc"),
        ) {
            (Ok(elements), Some(_)) => {
                assert_eq!(
                    names(&elements),
                    [
                        "valve",
                        "queue",
                        "videorate",
                        "vapostproc",
                        "videoconvert",
                        "capsfilter",
                        "fakesink"
                    ]
                );
            }
            (Err(Error::Built(_)), None) => {}
            (result, factory) => panic!("{result:?} with vapostproc {factory:?}"),
        }
    }

    /// VA-API's decoder of JPEG (its sink template in `GStreamer` 1.26)
    /// takes a camera's JPEG only parsed; `jpegdec` takes it as it is.
    #[test]
    fn a_decoder_that_asks_for_what_the_headers_say_is_fed_parsed() {
        let sent = caps("image/jpeg, width=(int)1280, height=(int)720, framerate=(fraction)30/1");
        let graphics = caps(
            "image/jpeg, sof-marker=(int)0, colorspace=(string){ sYUV, GRAY }, \
             sampling=(string){ YCbCr-4:2:0, YCbCr-4:2:2, YCbCr-4:4:4, GRAYSCALE }, \
             width=(int)[ 1, 16384 ], height=(int)[ 1, 16384 ], \
             interlace-mode=(string)progressive",
        );
        assert!(needs_parser(&sent, &graphics));
        assert!(!needs_parser(&sent, &caps("image/jpeg")));
        let parsed = caps(
            "image/jpeg, sof-marker=(int)0, colorspace=(string)sYUV, \
             sampling=(string)YCbCr-4:2:2, width=(int)1280, height=(int)720, \
             interlace-mode=(string)progressive, framerate=(fraction)30/1",
        );
        assert!(!needs_parser(&parsed, &graphics));
    }

    #[test]
    fn a_raw_camera_has_no_decoder_and_a_jpeg_camera_the_first_installed() {
        let raw = Choice {
            encoding: Encoding::Raw,
            format: Some("YUY2".to_owned()),
            width: 640,
            height: 480,
            rate: Rate::new(30, 1).unwrap_or_else(|| panic!("30/1 is a rate")),
        };
        let _ = caps("video/x-raw");
        let decoders = [
            ("atomosnosuchjpegdecoder", Unit::Graphics),
            ("jpegdec", Unit::Processor),
        ];
        assert_eq!(decoder(&raw, &decoders), None);
        let jpeg = Choice {
            encoding: Encoding::Jpeg,
            format: None,
            ..raw
        };
        assert_eq!(
            decoder(&jpeg, &decoders),
            Some(("jpegdec", Unit::Processor))
        );
        assert_eq!(decoder(&jpeg, &decoders[..1]), None);
    }

    #[test]
    fn a_way_the_processor_works_on_is_a_notice_and_one_it_does_not_information() {
        let direct = way::Path {
            sent: "YUY2".to_owned(),
            decoder: None,
            fed: Memory::Dmabuf,
            converter: None,
            shown: Shown::Dmabuf("YUYV".to_owned()),
            drawing: Drawing::Graphics,
        };
        assert_eq!(priority(&direct), Priority::Info);
        let converted = way::Path {
            converter: Some(Unit::Processor),
            shown: Shown::System("BGRx".to_owned()),
            ..direct.clone()
        };
        assert_eq!(priority(&converted), Priority::Notice);
        let software = way::Path {
            drawing: Drawing::Software,
            ..direct
        };
        assert_eq!(priority(&software), Priority::Notice);
    }

    /// Equivalence classes of the sink's caps: a DMA-BUF, a texture,
    /// system memory, caps without a format, none.
    #[test]
    fn what_the_viewfinder_s_sink_received_is_read_from_its_caps() {
        assert_eq!(
            shown(&caps(
                "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV"
            )),
            Some(Shown::Dmabuf("YUYV".to_owned()))
        );
        assert_eq!(
            shown(&caps("video/x-raw(memory:GLMemory), format=(string)RGBA")),
            Some(Shown::Texture("RGBA".to_owned()))
        );
        assert_eq!(
            shown(&caps("video/x-raw, format=(string)BGRx")),
            Some(Shown::System("BGRx".to_owned()))
        );
        assert_eq!(shown(&caps("video/x-raw")), None);
        assert_eq!(shown(&gstreamer::Caps::new_empty()), None);
    }

    /// The pad templates of the graphics processor's converters, abridged
    /// from `GStreamer` 1.26's (`gst-inspect-1.0`), `vapostproc` where
    /// `va` is true.
    fn converters_templates(
        va: bool,
    ) -> impl Fn(&str) -> Option<(gstreamer::Caps, gstreamer::Caps)> {
        move |name| {
            let (sink, source) = match name {
                "vapostproc" if va => (
                    "video/x-raw, format=(string){ NV12, I420, YUY2 }; \
                     video/x-raw(memory:DMABuf), format=(string)DMA_DRM",
                    "video/x-raw(memory:DMABuf), format=(string)DMA_DRM; \
                     video/x-raw, format=(string){ NV12, BGRx }",
                ),
                "glupload" => (
                    "video/x-raw, format=(string){ I420, YUY2, NV12, v210 }; \
                     video/x-raw(memory:DMABuf), format=(string)DMA_DRM",
                    "video/x-raw(ANY)",
                ),
                "glcolorconvert" => (
                    "video/x-raw(memory:GLMemory), format=(string){ RGBA, I420, YUY2, NV12, v210 }",
                    "video/x-raw(memory:GLMemory), format=(string){ RGBA, NV12 }; \
                     video/x-raw(memory:DMABuf), format=(string)DMA_DRM",
                ),
                _ => return None,
            };
            Some((caps(sink), caps(source)))
        }
    }

    /// Decision table over what the graphics processor offers: VA-API's
    /// post-processor first where it takes the format, GL where GTK draws
    /// with GL, the processor otherwise, and no converter where GTK takes
    /// the frames from system memory as they are.
    #[test]
    fn a_format_gtk_does_not_take_is_converted_by_the_first_graphics_converter_that_can() {
        let with_gl = caps(
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV; \
             video/x-raw(memory:GLMemory), format=(string){ RGBA, RGB }; \
             video/x-raw, format=(string){ BGRx, RGBx }",
        );
        let without_gl = caps(
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV; \
             video/x-raw, format=(string){ BGRx, RGBx }",
        );
        let fed = |format: &str| {
            caps(&format!(
                "video/x-raw, format=(string){format}, width=(int)640, height=(int)480, \
                 framerate=(fraction)30/1"
            ))
        };
        let gl: &[&str] = &["glupload", "glcolorconvert"];
        let va: &[&str] = &["vapostproc"];
        let table = [
            (fed("BGRx"), true, &with_gl, None),
            (fed("I420"), true, &with_gl, Some(va)),
            (fed("I420"), false, &with_gl, Some(gl)),
            (fed("I420"), false, &without_gl, None),
            (fed("v210"), true, &with_gl, Some(gl)),
            (fed("v210"), true, &without_gl, None),
        ];
        for (frames, vapostproc, takes, chosen) in table {
            let found = conversion(
                &CONVERTERS,
                &frames,
                takes,
                converters_templates(vapostproc),
            );
            assert_eq!(
                found.map(|(chain, _)| chain),
                chosen,
                "{frames} {vapostproc}"
            );
            assert!(found.is_none_or(|(_, unit)| unit == Unit::Graphics));
        }
        assert_eq!(
            conversion(&[], &fed("I420"), &with_gl, converters_templates(true)),
            None
        );
    }

    /// A converter is made element by element, in its chain's order; one
    /// with an element `GStreamer` cannot make is none, and leaves the
    /// frames to the processor's.
    #[test]
    fn a_converter_is_made_only_whole() {
        let _ = caps("video/x-raw");
        let names = |made: Option<(Vec<gstreamer::Element>, Unit)>| {
            made.map(|(elements, unit)| {
                let factories = elements
                    .iter()
                    .filter_map(|element| element.factory().map(|factory| factory.name()))
                    .collect::<Vec<_>>();
                (factories, unit)
            })
        };
        assert_eq!(
            names(made((&["identity", "videoconvert"], Unit::Graphics))),
            Some((
                vec!["identity".into(), "videoconvert".into()],
                Unit::Graphics
            ))
        );
        assert_eq!(
            names(made((
                &["identity", "atomostestnosuchconverter"],
                Unit::Graphics
            ))),
            None
        );
    }

    /// A front that cannot be linked fails as the decoder's own where there
    /// is a decoder, as the pipeline's where there is none.
    #[test]
    fn a_front_unlinked_is_the_decoder_s_failure_where_there_is_one() {
        let _ = caps("video/x-raw");
        // A sink has no source pad to link from.
        let failure = || {
            let sink = gstreamer::ElementFactory::make("fakesink")
                .build()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let source = gstreamer::ElementFactory::make("fakesrc")
                .build()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            sink.link(&source)
                .err()
                .unwrap_or_else(|| panic!("a sink linked to a source"))
        };
        assert!(matches!(linked(&[], failure()), Error::Built(_)));
        let decoder = gstreamer::ElementFactory::make("identity")
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(linked(&[decoder], failure()), Error::Decoding(_)));
    }

    /// The median time a frame of `format` at 1920 by 1080 takes through
    /// the viewfinder's way to a sink that takes `BGRx` from system
    /// memory, as `gtk4paintablesink` does: from the element of the
    /// program's own to the sink, on the one streaming thread, over 60
    /// frames; and whether `videoconvert` passed them untouched.
    fn way_through(format: &str) -> (Duration, bool) {
        let _ = caps("video/x-raw");
        crate::dmadrm::register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let description = format!(
            "videotestsrc num-buffers=60 pattern=colors ! video/x-raw,format={format},width=1920,height=1080,framerate=30/1 \
             ! {name} name=labelled ! videoconvert name=convert ! video/x-raw,format=BGRx ! fakesink name=sink sync=false",
            name = crate::dmadrm::NAME
        );
        let pipeline = gstreamer::parse::launch(&description)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .downcast::<gstreamer::Pipeline>()
            .unwrap_or_else(|_| panic!("a launch line of elements is a pipeline"));
        let entered: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let times: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
        let pad = |name: &str| {
            pipeline
                .by_name(name)
                .and_then(|element| element.static_pad("sink"))
                .unwrap_or_else(|| panic!("no {name}"))
        };
        let entering = Arc::clone(&entered);
        pad("labelled").add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
            entering
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .replace(Instant::now());
            gstreamer::PadProbeReturn::Ok
        });
        let reached = Arc::clone(&times);
        pad("sink").add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
            if let Some(start) = entered
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                reached
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(start.elapsed());
            }
            gstreamer::PadProbeReturn::Ok
        });
        pipeline
            .set_state(gstreamer::State::Playing)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let ended = pipeline.bus().and_then(|bus| {
            bus.timed_pop_filtered(
                gstreamer::ClockTime::from_seconds(120),
                &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
            )
        });
        assert!(
            matches!(
                ended.as_ref().map(|message| message.view()),
                Some(gstreamer::MessageView::Eos(_))
            ),
            "{ended:?}"
        );
        let untouched = pipeline
            .by_name("convert")
            .and_then(|element| element.downcast::<gstreamer_base::BaseTransform>().ok())
            .is_some_and(|convert| {
                gstreamer_base::prelude::BaseTransformExt::is_passthrough(&convert)
            });
        let _ = pipeline.set_state(gstreamer::State::Null);
        let mut times = times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(times.len(), 60);
        times.sort_unstable();
        (times[times.len() / 2], untouched)
    }

    /// The frame budget of the processor's way, the worst the viewfinder
    /// takes: a USB camera's 1080 lines of YUY2 converted to `BGRx` in
    /// less than a frame's period at 30 frames a second, so that the
    /// viewfinder keeps the camera's rate. Noise model: the median of 60
    /// frames on one streaming thread, which a loaded build machine
    /// delays for a few frames but not for half; the conversion takes a
    /// few milliseconds on a laptop's core, a fifth of the budget.
    #[test]
    fn the_processor_converts_a_1080p_frame_within_a_frame_s_period() {
        let (median, untouched) = way_through("YUY2");
        assert!(!untouched, "YUY2 is converted for a sink of BGRx");
        assert!(
            median < Duration::from_millis(33),
            "{median:?} a frame, beyond the 33 ms of a frame at 30 frames a second"
        );
    }

    /// A format the sink takes passes the way untouched: no conversion,
    /// and a fraction of the converted way's time.
    #[test]
    fn a_format_the_sink_takes_passes_the_way_untouched() {
        let (converted, _) = way_through("YUY2");
        let (median, untouched) = way_through("BGRx");
        assert!(untouched, "BGRx passes videoconvert untouched");
        assert!(
            median * 4 < converted,
            "{median:?} untouched against {converted:?} converted"
        );
    }

    /// A camera's DMA-BUF, offered as `DMA_DRM`, passes the viewfinder's
    /// `videoconvert` untouched to a sink that takes it: the conversion in
    /// the way is none where GTK imports the DMA-BUF.
    #[test]
    fn a_dmabuf_the_sink_takes_passes_the_conversion_untouched() {
        let _ = caps("video/x-raw");
        let dmabuf = "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, \
                      drm-format=(string)YUYV, width=(int)64, height=(int)48, \
                      framerate=(fraction)30/1";
        let pipeline = gstreamer::Pipeline::new();
        let camera = gstreamer::ElementFactory::make("appsrc")
            .property("caps", caps(dmabuf))
            .property_from_str("format", "time")
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let convert = gstreamer::ElementFactory::make("videoconvert")
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let taken = gstreamer::ElementFactory::make("capsfilter")
            .property("caps", caps(dmabuf))
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let sink = gstreamer::ElementFactory::make("fakesink")
            .property("sync", false)
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let chain = [&camera, &convert, &taken, &sink];
        pipeline
            .add_many(chain)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        gstreamer::Element::link_many(chain)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        pipeline
            .set_state(gstreamer::State::Playing)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut frame = gstreamer::Buffer::from_mut_slice(vec![0_u8; 64 * 48 * 2]);
        if let Some(frame) = frame.get_mut() {
            frame.set_pts(gstreamer::ClockTime::ZERO);
        }
        let pushed = camera.emit_by_name::<gstreamer::FlowReturn>("push-buffer", &[&frame]);
        assert_eq!(pushed, gstreamer::FlowReturn::Ok);
        let _ = camera.emit_by_name::<gstreamer::FlowReturn>("end-of-stream", &[]);
        let ended = pipeline.bus().and_then(|bus| {
            bus.timed_pop_filtered(
                gstreamer::ClockTime::from_seconds(30),
                &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
            )
        });
        assert!(
            matches!(
                ended.as_ref().map(|message| message.view()),
                Some(gstreamer::MessageView::Eos(_))
            ),
            "{ended:?}"
        );
        let untouched = convert
            .downcast_ref::<gstreamer_base::BaseTransform>()
            .is_some_and(gstreamer_base::prelude::BaseTransformExt::is_passthrough);
        let received = sink.static_pad("sink").and_then(|pad| pad.current_caps());
        let _ = pipeline.set_state(gstreamer::State::Null);
        assert!(untouched, "videoconvert passes a DMA-BUF it is handed");
        assert_eq!(received, Some(caps(dmabuf)));
    }
}
