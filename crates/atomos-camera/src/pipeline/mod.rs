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
//!     tee. ! [copy] ! queue ! vapostproc ! vah264lpenc ! h264parse ! mp4mux      a video on the graphics processor
//!     tee. ! [copy] ! queue ! [vapostproc] ! videoconvert ! videoflip ! vp9enc ! webmmux   or on the processor
//!     microphone ! queue ! audioconvert ! avenc_aac or opusenc ! the muxer       its sound, from the first frame, where it records any
//!     tee. ! valve ! [copy] ! queue ! videorate ! [vapostproc] ! videoconvert ! videoscale ! GRAY8 ! fakesink   QR codes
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
//! - **A raw camera's frames are lent** (`Frames::Lent`): its node takes
//!   each buffer back the cycle after it sent it, whoever still holds it,
//!   and the device writes a later picture into it -- PipeWire 1.4.2's
//!   output port (`impl-port.c`, `tee_process`) leaves the buffer's id in
//!   the node's `io`, which the V4L2 node (`v4l2-source.c`,
//!   `impl_node_process`) gives back to the driver at its next cycle,
//!   reading no busy mark; how many buffers the link has sets only how
//!   soon, never whether. On the test laptop's camera a frame held by
//!   reference across 150 frames had 178,927 of its 219,875 bytes
//!   rewritten (roadmap M22.347). So whatever holds a frame past its
//!   passing holds its own copy ([`Owned`]), made at once behind the
//!   source, on its streaming thread, before any queue: a picture's
//!   frame, taken as it passes the tee, and the frames of every branch
//!   that holds frames, by one rule (`held_way`) -- the copy as a frame
//!   enters the branch's queue (`owned_at`), the queue, then the
//!   conversion on the queue's thread, whichever unit converts, so that
//!   the memcpy alone runs on the camera's thread -- a video's frames and
//!   the frames the codes' branch reads, each that its valve lets in. A
//!   frame that cannot be copied is dropped, never passed on lent, and
//!   said once (`Uncopied`). The viewfinder alone shows the camera's
//!   own buffers, a frame or two each, no copy. A JPEG camera's frames
//!   are the decoder's (`Frames::Own`), copied by nothing: a picture
//!   holds the decoder's frame itself.
//! - **A picture** is the first frame the camera sends once the shutter is
//!   pressed, at most a frame period late -- the first to pass the tee
//!   once its pipeline is being built, so that the encoder's start delays
//!   no picture --, copied as it passes ([`Owned`]), and nothing is copied
//!   while nobody takes a picture (decision 0223 as amended 2026-12-30),
//!   encoded by a
//!   pipeline of its own, `appsrc ! [vapostproc] ! videoconvert !
//!   videoflip ! jpegenc ! filesink` (or `pngenc`, the person's choice),
//!   so that the camera's stream never waits for the encoder.
//! - **A capture's frames** are brought to system memory by the cheapest
//!   step that can ([`downloader`]): none for frames under system memory's
//!   caps -- a camera's DMA-BUF among them, which the processor reads where
//!   it lies -- and VA-API's post-processor for frames under a DMA-BUF's
//!   or VA's own caps, the graphics processor's decoder's.
//! - **A video** is a branch added to the tee while it records, with the
//!   microphone's sound where the person records sound, by the catalogue
//!   of encodings' one table: the first row the machine has and plays, the
//!   person's chosen codec first ([`atomos_encoding::recording::encoders`],
//!   [`plays`]) -- H.264 in MP4
//!   on the graphics processor where the project consents to patent-pool
//!   formats, AV1 or VP9 in `WebM` on it with the consent and a card
//!   without H.264, VP9 by libvpx on the processor without the consent or
//!   where the card encodes none; VA-API's elements come only with the
//!   consent. One that fails before its first frame gives way to the next
//!   of the machine's ([`Happened::Unstarted`]). On the graphics processor the
//!   frames go to the encoder by VA-API's post-processor, which uploads
//!   them where they lie in system memory and turns them there; on the
//!   processor they are brought to system memory and turned by
//!   `videoflip` ([`captured`]). Its time and its sound begin with the
//!   first frame the encoder takes ([`Pipeline::recorded`], `Beginning`):
//!   the frames the branch dropped while the encoder started are no part
//!   of it. A `WebM`
//!   muxer offsets its streams to begin at zero; no muxer is handed a tag,
//!   since a recording's metadata is the one metadata engine's to write
//!   (`atomos-metadata`, by the metadata engine's draft 0315, point 4:
//!   muxers get no tags; its writing comes with the metadata apps' blocks,
//!   the briefs 05- and 06-metadataapps; until that engine lands a
//!   recording carries none, and upstream's "Audio" title, #150, is gone
//!   with every title).
//!   It ends by an end of stream through the branch, which the muxer finishes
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
//!   `videorate` before any work but a raw camera's copy is done on them,
//!   their download from the graphics processor among it ([`downloader`]):
//!   a lent frame is copied as the valve lets it in, before the queue that
//!   holds it, every frame of the camera's rate while codes are read, as
//!   `videorate` holds the frame before the one it hands on --, as a person holds a
//!   code up for seconds; and a frame is read no larger than
//!   [`LONGEST_SIDE_READ`] a side, `videoscale` keeping its aspect. A
//!   frame's rows are read at the stride and from the offset its video
//!   meta says, or its caps where it has none. Each code read is said as
//!   [`Happened::Code`], its text converted from the character sets it
//!   designates ([`crate::codes::text`]); why a frame or a code went
//!   unread is said in the journal, once for each kind of reason while
//!   the stream runs ([`crate::codes::Reasons`]).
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

mod untaken;

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_camera_model::mode::{Choice, Encoding, Rate};
use atomos_camera_model::orientation::{Orientation, Rotation};
use atomos_camera_model::path::{self as way, Drawing, Shown};
use atomos_encoding::codec::VideoCodec;
use atomos_encoding::encoder::POST_PROCESSOR;
use atomos_encoding::picture::PictureFormat;
use atomos_encoding::recording;
use atomos_encoding::step::Step;
use atomos_encoding::unit::Unit;
use atomos_journal::Priority;
use atomos_journal::message::camera::{CAMERA_FRAMES_COUNTED, said_frames};
use gstreamer::prelude::*;
use gstreamer_base::prelude::*;
use gstreamer_video::prelude::*;

use crate::codes::{self, Reasons, Unread};
use crate::dmadrm::{self, DmaDrm};
use crate::gallery::Capture;
use untaken::{Counts, untaken_bound, untaken_watched};

/// The name of the message the recording's file sink posts when the end of
/// stream has reached it: the file is finished.
const RECORDED: &str = "atomos-camera-recorded";

/// The name of the message a recording's branch posts when its encoder took
/// no frame while the branch's queue let a second of them through
/// (`untaken_bound`): its encoder's way gave nothing, and the video is
/// [`Happened::Untaken`], so that the next encoder records.
const UNTAKEN: &str = "atomos-camera-untaken";

/// The field of an [`UNTAKEN`] message that holds the frames offered.
const OFFERED: &str = "offered";

/// The name of the message the codes' branch posts for each code it read
/// ([`Read::structure`]).
pub const CODE: &str = "atomos-camera-code";

/// The field of a [`CODE`] message that holds the code's text.
pub const TEXT: &str = "text";

/// The field of a [`CODE`] message that holds, for a code that is one
/// part of a message cut into several, its place among them, from nought.
pub const PART_INDEX: &str = "part-index";

/// The field of a [`CODE`] message that holds, for a code that is one
/// part of a message cut into several, how many parts there are.
pub const PART_TOTAL: &str = "part-total";

/// The field of a [`CODE`] message that holds, for a code that is one
/// part of a message cut into several, the whole message's parity.
pub const PART_PARITY: &str = "part-parity";

/// The name of the codes' branch's sink.
pub const CODES: &str = "codes";

/// The most frames a second the codes' branch reads.
pub const READINGS: i32 = 5;

/// The longest side of a frame the codes' branch reads, in pixels: a
/// camera's larger frames are scaled down to it, their aspect kept.
/// Measurement 0331: a 1080p frame is read whole -- scaled down to 1280 by
/// 720, four of the corpus's forty codes of 3 and 3.5 pixels a module were
/// lost, none at full size --, in about 10 ms; a 4K frame halved to it
/// still reads a version-7 code of 9 pixels a module, in 9 to 11 ms rather
/// than 32 to 46 ms at full size.
pub const LONGEST_SIDE_READ: i32 = 1920;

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
    /// The camera's source cannot say what its stream is
    /// ([`crate::devices::declared`]).
    #[error(transparent)]
    Undeclared(#[from] crate::devices::Undeclared),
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
    /// The machine has no encoder of the catalogue's table, with the parser,
    /// the muxer and the post-processor it needs: no video can be recorded.
    #[error("no encoder of video is installed")]
    NoEncoder,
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
    /// An element has no property of a setting it was given, or takes not
    /// the value given.
    #[error("{element} takes no {property} of {value}")]
    Unset {
        /// The element.
        element: &'static str,
        /// The property.
        property: &'static str,
        /// The value, as text.
        value: String,
    },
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

/// Why a capture or the camera's stream failed: an error of GStreamer's,
/// whose message names the capture's file, or one the pipeline meets
/// itself, in words of its own that name none (CONTRIBUTING §12d).
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// GStreamer's error, its cause, which the kit's journal says by its
    /// code's name alone (`atomos_desktop_kit::journal::said`).
    #[error("an error of GStreamer's")]
    Foreign(#[source] glib::Error),
    /// A picture's camera was given up while the picture was written.
    #[error("the picture was cut off: its camera was given up before it was written")]
    CutOff,
    /// A video was stopped before its first frame reached its file.
    #[error("the video was stopped before its first frame")]
    Unbegun,
    /// A video's end did not reach its file within [`FINISHING`].
    #[error("the video's end did not reach its file in time")]
    Unfinished,
    /// The camera's stream ended: its node is gone.
    #[error("the camera's stream ended")]
    Ended,
    /// No frame came from the camera for its stall's bound, in whole
    /// seconds, rounded up ([`stall_bound`]).
    #[error("the camera's stream stopped: no frame came for {seconds} s")]
    Stalled {
        /// The bound, in seconds.
        seconds: u128,
    },
}

/// What the pipeline says to its window.
#[derive(Debug)]
pub enum Happened {
    /// A picture is written.
    Photographed(Capture),
    /// A picture could not be written, at its path.
    Unphotographed(PathBuf, Failure),
    /// A video is finished.
    Recorded(Capture),
    /// A video failed, at its path; what was written of it is kept.
    Unrecorded(PathBuf, Failure),
    /// A video failed before anything reached its file, at its path: its
    /// encoder's way failed, which another encoder's may not.
    Unstarted(PathBuf, glib::Error),
    /// A video given up before anything reached its file, at its path:
    /// its encoder was handed no frame while its branch was offered a
    /// second of them (`untaken_bound`). Another encoder's way may take
    /// them; this one's is passed over while the window is open.
    Untaken(PathBuf, glib::Error),
    /// A QR code was read.
    Code(Read),
    /// The camera's stream failed.
    Failed(Failure),
    /// The camera's stream failed in the decoder of its JPEG frames.
    Undecoded(glib::Error),
}

/// A QR code read, as the codes' branch hands it to the window: its text,
/// converted to UTF-8 ([`crate::codes::text`]), and which part it is of a
/// message cut into several, where it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// Its text.
    pub text: String,
    /// Its place among the parts of a message cut into several.
    pub part: Option<atomos_qr::Part>,
}

impl Read {
    /// The structure of its [`CODE`] message: the text in [`TEXT`], and a
    /// part's place, total and parity in [`PART_INDEX`], [`PART_TOTAL`]
    /// and [`PART_PARITY`].
    #[must_use]
    pub fn structure(&self) -> gstreamer::Structure {
        let mut structure = gstreamer::Structure::builder(CODE)
            .field(TEXT, self.text.as_str())
            .build();
        if let Some(part) = self.part {
            structure.set(PART_INDEX, part.index);
            structure.set(PART_TOTAL, part.total);
            structure.set(PART_PARITY, part.parity);
        }
        structure
    }

    /// The code `structure`, a [`CODE`] message's, holds: none where it has
    /// no text, or a part's fields not all three.
    #[must_use]
    pub fn of(structure: &gstreamer::StructureRef) -> Option<Self> {
        let text = structure.get::<String>(TEXT).ok()?;
        let [index, total, parity] =
            [PART_INDEX, PART_TOTAL, PART_PARITY].map(|name| structure.get_optional::<u8>(name));
        let part = match (index, total, parity) {
            (Ok(None), Ok(None), Ok(None)) => None,
            (Ok(Some(index)), Ok(Some(total)), Ok(Some(parity))) => Some(atomos_qr::Part {
                index,
                total,
                parity,
            }),
            _ => return None,
        };
        Some(Self { text, part })
    }
}

/// Whose the frames that pass the camera's tee are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Frames {
    /// A raw camera's: its node's own buffers, lent, which it takes back
    /// and has written into again a few frames later whoever holds them
    /// (the module's documentation).
    Lent,
    /// A JPEG camera's, decoded: the decoder's buffers, the pipeline's
    /// own, freed by their last holder alone.
    Own,
}

/// A frame the Camera holds past the moment it passes: a raw camera's
/// (`Frames::Lent`) as a copy of its bytes and its metadata, made as it
/// passed, which nothing but its holders reads and nothing writes into; a
/// JPEG camera's (`Frames::Own`) as the decoder's frame itself. The one
/// form a frame is kept in beyond the probe or pad it was handed to.
#[derive(Debug, Clone)]
pub struct Owned(gstreamer::Buffer);

impl Owned {
    /// `frame`, copied whole -- its memory with it -- while it passes.
    ///
    /// # Errors
    ///
    /// Where its memory cannot be read.
    pub fn copied(frame: &gstreamer::BufferRef) -> Result<Self, glib::BoolError> {
        frame.copy_deep().map(Self)
    }

    /// `frame`, whose it is being `frames`: copied where it is lent, held
    /// where it is the pipeline's own.
    fn of(frame: &gstreamer::BufferRef, frames: Frames) -> Result<Self, glib::BoolError> {
        match frames {
            Frames::Lent => Self::copied(frame),
            Frames::Own => Ok(Self(frame.to_owned())),
        }
    }

    /// The frame.
    #[must_use]
    pub fn frame(&self) -> &gstreamer::BufferRef {
        &self.0
    }
}

/// A picture waiting for its frame: the next to pass the tee once it was
/// asked for, kept for it ([`Owned`]) while its pipeline starts, and handed
/// to its source once both are there.
#[derive(Debug)]
struct Waiting {
    /// Which of the pipeline's pictures it is.
    picture: u64,
    /// Its frame once one passed, or why it could not be kept.
    frame: Option<Result<Owned, glib::BoolError>>,
    /// Its pipeline's source, and the caps it hands the frame on under,
    /// once that pipeline plays.
    source: Option<(gstreamer::Element, gstreamer::Caps)>,
}

/// The camera's frames as they pass the tee: whose they are, when the last
/// came, and the pictures waiting for the next.
#[derive(Debug)]
struct Kept {
    /// Whose the frames are: what keeping one takes.
    frames: Frames,
    /// Whether the camera stopped: no frame is taken any more.
    stopped: bool,
    /// When the last frame passed, on the monotonic clock: the pipeline's
    /// clock may be the camera's own, which stands still with its frames.
    arrived: Option<Instant>,
    /// The pictures asked for so far, which names the next.
    asked: u64,
    /// The pictures waiting.
    waiting: Vec<Waiting>,
    /// The frames the camera sent since it began streaming
    /// ([`Pipeline::received`]).
    received: u64,
}

impl Kept {
    /// Nothing passed yet of a camera whose `frames` they are.
    fn new(frames: Frames) -> Self {
        Self {
            frames,
            stopped: false,
            arrived: None,
            asked: 0,
            waiting: Vec::new(),
            received: 0,
        }
    }

    /// A picture asked for: the next frame is kept for it. Which it is;
    /// none where the camera sent no frame yet or stopped.
    fn wait(&mut self) -> Option<u64> {
        if self.arrived.is_none() || self.stopped {
            return None;
        }
        self.asked += 1;
        self.waiting.push(Waiting {
            picture: self.asked,
            frame: None,
            source: None,
        });
        Some(self.asked)
    }

    /// The pipeline of `picture` plays, from `source` under `caps`: handed
    /// its frame where one was kept, and the frame to come otherwise. A
    /// picture cut off meanwhile -- the camera stopped -- is handed none.
    fn ready(&mut self, picture: u64, source: gstreamer::Element, caps: gstreamer::Caps) {
        let Some(at) = self
            .waiting
            .iter()
            .position(|waiting| waiting.picture == picture)
        else {
            return;
        };
        let mut waiting = self.waiting.remove(at);
        if let Some(frame) = &waiting.frame {
            delivered(&source, &caps, frame.as_ref());
        } else {
            waiting.source = Some((source, caps));
            self.waiting.insert(at, waiting);
        }
    }

    /// `picture` is given up: its pipeline could not be built or played.
    fn forget(&mut self, picture: u64) {
        self.waiting.retain(|waiting| waiting.picture != picture);
    }

    /// Takes the frame `data` carries -- a list's last --, while the camera
    /// runs, as come at `now`: when it came kept, the frame counted, and
    /// the frame kept for each picture waiting for one ([`Owned`]), made
    /// here, as it passes, and handed to those whose pipeline plays. A
    /// frame on its way as the camera stops is taken by nothing.
    fn keep(&mut self, data: Option<&gstreamer::PadProbeData>, now: Instant) {
        let Some(frame) = carried(data).last() else {
            return;
        };
        if self.stopped {
            return;
        }
        self.arrived = Some(now);
        self.received += 1;
        if self.waiting.iter().all(|waiting| waiting.frame.is_some()) {
            return;
        }
        let kept = Owned::of(frame, self.frames);
        self.waiting.retain_mut(|waiting| {
            let frame = waiting.frame.get_or_insert_with(|| kept.clone());
            match &waiting.source {
                Some((source, caps)) => {
                    delivered(source, caps, frame.as_ref());
                    false
                }
                None => true,
            }
        });
    }
}

/// Hands `source`, a picture's, the frame `kept` under `caps`, and its
/// end; a frame that could not be kept fails the picture, on its
/// pipeline's bus, with the reason.
fn delivered(
    source: &gstreamer::Element,
    caps: &gstreamer::Caps,
    kept: Result<&Owned, &glib::BoolError>,
) {
    match kept {
        Ok(frame) => {
            let sample = gstreamer::Sample::builder()
                .buffer(&frame.0)
                .caps(caps)
                .build();
            let _ = source.emit_by_name::<gstreamer::FlowReturn>("push-sample", &[&sample]);
            let _ = source.emit_by_name::<gstreamer::FlowReturn>("end-of-stream", &[]);
        }
        Err(error) => {
            let _ = source.post_message(
                gstreamer::message::Error::builder(
                    gstreamer::ResourceError::Read,
                    &format!(
                        "the camera's frame could not be copied for the picture: {}",
                        atomos_error::said(error)
                    ),
                )
                .src(source)
                .build(),
            );
        }
    }
}

/// The frames a probe's `data` carries: a buffer's one, a list's each.
fn carried<'frames>(
    data: Option<&'frames gstreamer::PadProbeData<'_>>,
) -> impl Iterator<Item = &'frames gstreamer::BufferRef> {
    let (one, list) = match data {
        Some(gstreamer::PadProbeData::Buffer(frame)) => (Some(frame.as_ref()), None),
        Some(gstreamer::PadProbeData::BufferList(list)) => (None, Some(list.iter())),
        _ => (None, None),
    };
    one.into_iter().chain(list.into_iter().flatten())
}

/// The places in memory `frame`'s bytes lie in: each memory's root, the
/// memory every share of it was made from, by its address. Two frames
/// that share a place share bytes.
#[must_use]
pub fn roots(frame: &gstreamer::BufferRef) -> Vec<usize> {
    frame
        .iter_memories()
        .map(|memory| {
            let mut root = memory;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            std::ptr::from_ref(root).addr()
        })
        .collect()
}

/// The frames `data` carries put in place by copies of their own, made by
/// `copy` ([`Owned::copied`]): a buffer's, or each of a list's.
///
/// # Errors
///
/// Where a frame cannot be copied, its memory unreadable: `data` stays as
/// it was.
fn copied(
    data: &mut Option<gstreamer::PadProbeData>,
    copy: impl Fn(&gstreamer::BufferRef) -> Result<Owned, glib::BoolError>,
) -> Result<(), glib::BoolError> {
    match data {
        Some(gstreamer::PadProbeData::Buffer(frame)) => *frame = copy(frame)?.0,
        Some(gstreamer::PadProbeData::BufferList(list)) => {
            let mut copies = gstreamer::BufferList::new_sized(list.len());
            {
                let into = copies.make_mut();
                for frame in list.iter() {
                    into.add(copy(frame)?.0);
                }
            }
            *list = copies;
        }
        _ => {}
    }
    Ok(())
}

/// What a part of a branch does with a lent frame it could not copy: it
/// drops it, never passing it on lent, and says so the first time.
struct Uncopied {
    /// Whether it was said.
    said: AtomicBool,
    /// How it is said.
    say: Saying,
}

/// How a frame not copied is said: of the pad it was leaving, and the
/// reason.
type Saying = Box<dyn Fn(&gstreamer::Pad, &glib::BoolError) + Send + Sync>;

impl Uncopied {
    /// Said as the failure of the element whose pad the frame was leaving,
    /// on the bus.
    fn posted() -> Self {
        Self::said_by(|pad, error| {
            if let Some(element) = pad.parent_element() {
                let _ = element.post_message(
                    gstreamer::message::Error::builder(
                        gstreamer::ResourceError::Read,
                        &format!(
                            "the camera's frame could not be copied: {}",
                            atomos_error::said(error)
                        ),
                    )
                    .src(&element)
                    .build(),
                );
            }
        })
    }

    /// Said by `say`.
    fn said_by(say: impl Fn(&gstreamer::Pad, &glib::BoolError) + Send + Sync + 'static) -> Self {
        Self {
            said: AtomicBool::new(false),
            say: Box::new(say),
        }
    }

    /// The frame leaving `pad`, which could not be copied for `error`,
    /// dropped, and said where it is the first.
    fn dropped(&self, pad: &gstreamer::Pad, error: &glib::BoolError) -> gstreamer::PadProbeReturn {
        if !self.said.swap(true, Ordering::SeqCst) {
            (self.say)(pad, error);
        }
        gstreamer::PadProbeReturn::Drop
    }
}

/// The frames leaving `pad` made the pipeline's own where the camera's are
/// lent ([`Frames::Lent`]): each copied there ([`Owned`]), on the thread
/// that pushes it, before anything behind it can hold it ([`owned`]).
fn owned_at(frames: Frames, pad: &gstreamer::Pad, uncopied: Uncopied) {
    if frames == Frames::Own {
        return;
    }
    pad.add_probe(
        gstreamer::PadProbeType::BUFFER | gstreamer::PadProbeType::BUFFER_LIST,
        move |pad, info| owned(pad, &mut info.data, &uncopied, Owned::copied),
    );
}

/// What the probe of [`owned_at`] does with the frames `data` carries as
/// they leave `pad`: puts them in place by their copies, made by `copy`,
/// and passes them on; where one cannot be copied, drops them -- never
/// passing a lent frame on -- and says so the first time, by `uncopied`.
fn owned(
    pad: &gstreamer::Pad,
    data: &mut Option<gstreamer::PadProbeData>,
    uncopied: &Uncopied,
    copy: impl Fn(&gstreamer::BufferRef) -> Result<Owned, glib::BoolError>,
) -> gstreamer::PadProbeReturn {
    match copied(data, copy) {
        Ok(()) => gstreamer::PadProbeReturn::Ok,
        Err(error) => uncopied.dropped(pad, &error),
    }
}

/// The frames that pass `tee`'s sink, whose they being `frames`, timed,
/// and the next one kept for each picture waiting, as it passes
/// ([`Kept`]).
fn passing(tee: &gstreamer::Element, frames: Frames) -> Result<Arc<Mutex<Kept>>, Error> {
    let passing = Arc::new(Mutex::new(Kept::new(frames)));
    let kept = Arc::clone(&passing);
    tee.static_pad("sink")
        .ok_or(Error::Malformed("camera's tee"))?
        .add_probe(
            gstreamer::PadProbeType::BUFFER | gstreamer::PadProbeType::BUFFER_LIST,
            move |_, info| {
                kept.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .keep(info.data.as_ref(), Instant::now());
                gstreamer::PadProbeReturn::Ok
            },
        );
    Ok(passing)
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
    /// The frames its encoder took: none before the first, which begins
    /// it whatever it carries.
    span: Arc<Mutex<Option<Span>>>,
    /// Whether it was stopped before its encoder took a frame: set with
    /// `span` held, and its encoder takes none after it.
    closed: Arc<AtomicBool>,
    /// Whether its end of stream is on its way.
    ending: bool,
    /// Whether a buffer reached its file: a failure before it is
    /// [`Happened::Unstarted`], which another encoder may not meet.
    written: Arc<AtomicBool>,
    /// The frames that entered its branch, and those handed on to its
    /// encoder's sink, taken or withheld there ([`untaken_watched`]).
    counts: Arc<Counts>,
}

/// The frames a recording took, begun by the first its encoder took: a
/// frame is recorded whether or not it carries a presentation
/// time, and its video is finished at its stop, while only the frames
/// that carry one say how long it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    /// The presentation time of the first frame taken that carried one,
    /// and the latest of any, where one of them carried any.
    times: Option<(gstreamer::ClockTime, gstreamer::ClockTime)>,
}

impl Span {
    /// The span with a frame taken, `at` its presentation time where it
    /// carries one: the first frame's own, or one more.
    fn with(span: Option<Self>, at: Option<gstreamer::ClockTime>) -> Self {
        let times = span.and_then(|span| span.times);
        Self {
            times: match (times, at) {
                (Some((first, last)), Some(at)) => Some((first, last.max(at))),
                (None, Some(at)) => Some((at, at)),
                (times, None) => times,
            },
        }
    }

    /// How long the frames taken run: nought until two frames carried a
    /// presentation time.
    fn length(self) -> gstreamer::ClockTime {
        self.times
            .map_or(gstreamer::ClockTime::ZERO, |(first, last)| {
                last.saturating_sub(first)
            })
    }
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
    /// Whose the frames that pass the tee are.
    frames: Frames,
    /// The camera's frames as they pass the tee: the time of the last, and
    /// the pictures waiting for the next.
    passing: Arc<Mutex<Kept>>,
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
        let frames = if decoding.is_empty() {
            Frames::Lent
        } else {
            Frames::Own
        };
        pipeline.add_many(&decoding)?;
        let front = std::iter::once(&filter)
            .chain(&decoding)
            .chain(std::iter::once(&tee));
        gstreamer::Element::link_many(front).map_err(|error| linked(&decoding, error))?;
        refusing(&decoding);
        let fed = fed(choice, &decoding);
        let viewfinder = Viewfinder::built(&pipeline, &tee, &fed, converters)?;
        // Why frames or codes went unread, said once for each kind in the
        // pipeline's stream: a pipeline is played once, and a camera
        // started again is a pipeline of its own, with reasons of its own.
        let reasons = Arc::new(Mutex::new(Reasons::default()));
        let codes = codes_branch(&fed, frames, &reasons)?;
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
        // capture", every buffer removed); the viewfinder shows the
        // camera's own buffers, not copies. The request stops at the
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
        let passing = passing(&tee, frames)?;
        let built = Rc::new(Self {
            graph: pipeline,
            tee,
            viewfinder,
            choice: choice.clone(),
            decoder,
            decoding,
            orientation,
            frames,
            passing,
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

    /// How the camera's frames are turned for a picture and a video.
    #[must_use]
    pub const fn orientation(&self) -> Orientation {
        self.orientation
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
            .passing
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
        // No frame is taken after: `pipewiresrc` frees its stream's buffers
        // as it stops, and the pictures still waiting are cut off below.
        {
            let mut kept = self.passing.lock().unwrap_or_else(PoisonError::into_inner);
            kept.stopped = true;
            kept.waiting.clear();
        }
        self.stop_detecting_stalls();
        // A picture being written, or waiting for its frame.
        for still in self.stills.take() {
            let _ = still.graph.set_state(gstreamer::State::Null);
            (self.said)(Happened::Unphotographed(still.path, Failure::CutOff));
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

    /// Writes the next frame the camera sends to `path`, a file that exists
    /// and is empty, encoded as `picture` says: the first to pass the tee
    /// after the call, kept as it passes ([`Owned`]) -- copied, since a raw
    /// camera's frame is lent (`Frames::Lent`) and the one before may be
    /// written into already -- while the picture's pipeline starts.
    /// [`Happened::Photographed`] says when it is written; a camera that
    /// stops first cuts it off.
    ///
    /// # Errors
    ///
    /// Where the camera sent no frame yet, or the encoder cannot be built.
    pub fn photograph(
        self: &Rc<Self>,
        path: &Path,
        format: PictureFormat,
        step: Step,
    ) -> Result<(), Error> {
        let picture = self
            .passing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .wait()
            .ok_or(Error::NoFrame)?;
        let still = self.still(path, format, step);
        let mut kept = self.passing.lock().unwrap_or_else(PoisonError::into_inner);
        match still {
            Ok((still, source, caps)) => {
                kept.ready(picture, source, caps);
                self.stills.borrow_mut().push(still);
                Ok(())
            }
            Err(error) => {
                kept.forget(picture);
                Err(error)
            }
        }
    }

    /// The pipeline that writes a picture to `path`, encoded as `format`
    /// says at `step`, playing, its source and the caps it is fed under.
    ///
    /// # Errors
    ///
    /// Where the camera's caps are not known yet, or the encoder cannot be
    /// built or played.
    fn still(
        self: &Rc<Self>,
        path: &Path,
        format: PictureFormat,
        step: Step,
    ) -> Result<(Still, gstreamer::Element, gstreamer::Caps), Error> {
        let caps = self
            .tee
            .static_pad("sink")
            .and_then(|pad| pad.current_caps())
            .ok_or(Error::NoFrame)?;
        let still = gstreamer::Pipeline::with_name("picture");
        let source = gstreamer::ElementFactory::make("appsrc")
            .property("caps", &caps)
            .property_from_str("format", "time")
            .build()?;
        let encoder = configured(format.encoder(), &format.settings(step))?;
        let file = gstreamer::ElementFactory::make("filesink")
            .property("location", path)
            .build()?;
        let mut chain = vec![source.clone()];
        chain.extend(captured(&caps, self.orientation, Unit::Processor)?);
        // The frames in the form the format's encoder is to be fed: a
        // JPEG's in its own colorimetry, which `videoconvert` does not
        // choose by itself (measurement 0366).
        if let Some(fed) = format.caps() {
            chain.push(
                gstreamer::ElementFactory::make("capsfilter")
                    .property_from_str("caps", fed)
                    .build()?,
            );
        }
        chain.extend([encoder, file]);
        still.add_many(&chain)?;
        gstreamer::Element::link_many(&chain)?;
        let written = Capture {
            path: path.to_owned(),
            media_type: format.media_type(),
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
        played(&still)?;
        Ok((
            Still {
                graph: still,
                path: path.to_owned(),
                _watch: watch,
            },
            source,
            caps,
        ))
    }

    /// Records a video to `path`, a file of `video`'s container that exists
    /// and is empty,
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
        video: &recording::Recording,
    ) -> Result<(), Error> {
        if self.recording.borrow().is_some() {
            return Err(Error::Recording);
        }
        let caps = self
            .tee
            .static_pad("sink")
            .and_then(|pad| pad.current_caps())
            .ok_or(Error::NoFrame)?;
        // The video's time is its frames': a camera that sends none
        // records nothing, and its time stands at nought for the person
        // to see, where the pipeline's clock would count on (2026-12-23:
        // a stalled source, and a video "stopped before its first frame"
        // after two seconds of a counter that ran). They are counted as
        // the encoder takes them (`branch`), behind the queue that
        // drops what the branch cannot keep up with: a frame dropped
        // there is no frame of the file (2026-12-25: a video of two
        // seconds by its time held 0.87 s, its first frames dropped
        // while the encoder started). The probes are in place before the
        // tee feeds the branch, so that no frame passes uncounted.
        let span = Arc::new(Mutex::new(None));
        let closed = Arc::new(AtomicBool::new(false));
        let (bin, ghost, written) = branch(
            path,
            microphone.as_ref(),
            video,
            (
                captured(&caps, self.orientation, video.unit())?,
                self.frames,
            ),
            Arc::clone(&span),
            Arc::clone(&closed),
        )?;
        let counts = untaken_watched(
            &bin,
            &ghost,
            video.row.encoder.element,
            untaken_bound(self.choice.rate),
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
            self.take_away(&bin);
            return Err(error);
        }
        self.recording.replace(Some(Recording {
            bin,
            pad,
            entry: ghost,
            microphone,
            path: path.to_owned(),
            media_type: video.row.format().media_type(),
            span,
            closed,
            ending: false,
            written,
            counts,
        }));
        Ok(())
    }

    /// The video recorded to `path` given up where its encoder still took
    /// no frame -- none was handed on to its sink, though the branch's
    /// queue let `offered` frames through ([`untaken_watched`]) -- and said as
    /// [`Happened::Untaken`], so that the next encoder records; closed
    /// first, so that a frame on its way after this is not taken.
    fn untaken(&self, path: &Path, offered: u64) {
        let untaken = self
            .recording
            .borrow()
            .as_ref()
            .filter(|recording| recording.path == path && !recording.ending)
            .is_some_and(|recording| {
                let span = recording
                    .span
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let untaken = span.is_none() && recording.counts.handed.load(Ordering::SeqCst) == 0;
                if untaken {
                    recording.closed.store(true, Ordering::SeqCst);
                }
                untaken
            });
        if untaken {
            let error = glib::Error::new(
                gstreamer::StreamError::Failed,
                &format!("the encoder was handed none of the {offered} frames offered it"),
            );
            self.finish(path, Happened::Untaken(path.to_owned(), error));
        }
    }

    /// How long the frames of the video being recorded run, from its
    /// first frame to its last, as its encoder took them: none where no
    /// video is recorded, or no frame has come yet.
    #[must_use]
    pub fn recorded(&self) -> Option<gstreamer::ClockTime> {
        let recording = self.recording.borrow();
        let span = *recording
            .as_ref()?
            .span
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        span.map(Span::length)
    }

    /// The frames the camera sent since it began streaming: what the
    /// window says as the mode changes ([`CAMERA_FRAMES_COUNTED`]), which
    /// a reader of the journal holds against the frames the screen showed.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.passing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .received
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
            // A video whose encoder took no frame is none: it is closed,
            // so that none is taken after its time stood at nought for
            // the person to see, and its end would finish a file without
            // a picture -- the frames still on their way to its encoder,
            // or held there until the sound began (`taken`), with them
            // (2026-12-25: a microphone silent for its first seconds).
            let begun = {
                let span = recording
                    .span
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let begun = span.is_some();
                if !begun {
                    recording.closed.store(true, Ordering::SeqCst);
                }
                begun
            };
            if begun {
                recording.entry.send_event(gstreamer::event::Eos::new());
                if let Some(microphone) = &recording.microphone {
                    microphone.send_event(gstreamer::event::Eos::new());
                }
            }
            (recording.path.clone(), begun)
        };
        if !begun {
            self.finish(&path.clone(), Happened::Unrecorded(path, Failure::Unbegun));
            return;
        }
        // The bound holds the pipeline, so that a camera given up lives on
        // until its video is finished.
        let pipeline = Rc::clone(self);
        glib::timeout_add_local_once(FINISHING, move || {
            pipeline.finish(
                &path.clone(),
                Happened::Unrecorded(path, Failure::Unfinished),
            );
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
            self.take_away(&recording.bin);
            atomos_journal::say(
                Priority::Info,
                &CAMERA_FRAMES_COUNTED,
                said_frames(recording.counts.counted()),
            );
            (self.said)(happened);
        }
        if self.retired.get() {
            self.stop();
        }
    }

    /// Takes `branch` out of the pipeline for good: withdrawn from its
    /// state changes and stopped first ([`withdrawn`]), then removed, so
    /// that it is in `NULL` when its last reference goes.
    fn take_away(&self, branch: &gstreamer::Bin) {
        withdrawn(branch);
        let _ = self.graph.remove(branch);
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
            .map(|recording| {
                (
                    Capture {
                        path: recording.path.clone(),
                        media_type: recording.media_type,
                    },
                    recording.written.load(Ordering::SeqCst),
                )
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
                if let Some(read) = message.structure().and_then(Read::of) {
                    (self.said)(Happened::Code(read));
                }
            }
            (gstreamer::MessageView::Application(application), Some((written, _)))
                if application
                    .structure()
                    .is_some_and(|structure| structure.name() == UNTAKEN) =>
            {
                let offered = application
                    .structure()
                    .and_then(|structure| structure.get::<u64>(OFFERED).ok())
                    .unwrap_or_default();
                self.untaken(&written.path, offered);
            }
            (gstreamer::MessageView::Application(application), Some((written, _)))
                if application
                    .structure()
                    .is_some_and(|structure| structure.name() == RECORDED) =>
            {
                self.finish(&written.path.clone(), Happened::Recorded(written));
            }
            // An error of the recording's branch ends the recording: one
            // before any buffer reached the file is the encoder's way's.
            (gstreamer::MessageView::Error(error), Some((written, begun))) => {
                let path = written.path.clone();
                self.finish(
                    &path,
                    if begun {
                        Happened::Unrecorded(written.path, Failure::Foreign(error.error()))
                    } else {
                        Happened::Unstarted(written.path, error.error())
                    },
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
                    Happened::Failed(Failure::Foreign(error.error()))
                });
            }
            (gstreamer::MessageView::Eos(_), None) if !self.retired.get() => {
                (self.said)(Happened::Failed(Failure::Ended));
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
fn stalled(bound: Duration) -> Failure {
    Failure::Stalled {
        seconds: bound.as_millis().div_ceil(1000),
    }
}

/// `branch`, a bin of the pipeline about to be taken out of it, held out
/// of the pipeline's own state changes and brought to `NULL`, its
/// streaming threads ended. Held out first: a branch added to a playing
/// camera makes the pipeline wait for it to preroll, and the pipeline's
/// return to `PLAYING` sets every child it holds -- a branch already
/// stopped too, between its stop and its removal, which would then be
/// freed with its threads running in it (roadmap M22.362). Locked, the
/// pipeline passes it by (`GstBin`'s locked state), and its stop is the
/// last change it sees. [`Pipeline::take_away`] is its one caller.
fn withdrawn(branch: &gstreamer::Bin) {
    branch.set_locked_state(true);
    let _ = branch.set_state(gstreamer::State::Null);
}

/// Plays `graph`, a pipeline of its own; where it refuses, it is stopped
/// whole again first, so that no element its start reached is left
/// running -- or ready -- when it is dropped.
///
/// # Errors
///
/// The pipeline's refusal to play.
pub(crate) fn played(
    graph: &gstreamer::Pipeline,
) -> Result<gstreamer::StateChangeSuccess, gstreamer::StateChangeError> {
    graph.set_state(gstreamer::State::Playing).inspect_err(|_| {
        let _ = graph.set_state(gstreamer::State::Null);
    })
}

/// The branch that records a video to `path` with the sound of
/// `microphone`, where there is one, in `video`'s profile, its frames --
/// the camera's, whose they are -- brought to the encoder by `captured`
/// ([`captured`]) behind its queue, a lent frame copied as it enters it
/// ([`held_way`]), each
/// frame the encoder takes added to `span` until the recording is
/// `closed`, and the pad the tee feeds it on: built, not yet in the
/// pipeline.
fn branch(
    path: &Path,
    microphone: Option<&gstreamer::Element>,
    video: &recording::Recording,
    (captured, whose): (Vec<gstreamer::Element>, Frames),
    span: Arc<Mutex<Option<Span>>>,
    closed: Arc<AtomicBool>,
) -> Result<(gstreamer::Bin, gstreamer::GhostPad, Arc<AtomicBool>), Error> {
    let bin = gstreamer::Bin::with_name("recording");
    // A branch that cannot keep up -- an encoder too slow, a microphone
    // that sends nothing -- drops frames of its own, and never holds
    // the viewfinder; the frames' conversion is its work, on its queue's
    // thread, and a raw camera's frames enter that queue as copies
    // (`held_way`).
    let queue = gstreamer::ElementFactory::make("queue")
        .property_from_str("leaky", "downstream")
        .build()?;
    let encoder = configured(video.row.encoder.element, &video.settings())?;
    let parser = video
        .row
        .encoder
        .codec
        .parser()
        .map(|parser| configured(parser, &[]))
        .transpose()?;
    let buffered = gstreamer::ElementFactory::make("queue").build()?;
    // The muxer writes the content alone: a recording's metadata is the
    // one metadata engine's to write (its draft 0315, point 4; the
    // briefs 05- and 06-metadataapps), and a muxer
    // that never names a tag can never write a second form of one. A
    // container without a muxer is in no row of the table, and is made by
    // no name.
    let muxer = configured(
        video.container().muxer().unwrap_or_default(),
        &video.muxer_settings(),
    )?;
    // The file takes no part in the pipeline's preroll, as no sink added
    // to a running camera may: a branch that fails before its first frame
    // would otherwise hold the whole pipeline paused, the viewfinder and
    // the next encoder's branch with it, until the branch is taken away.
    let file = gstreamer::ElementFactory::make("filesink")
        .property("location", path)
        .property("async", false)
        .build()?;
    let holding = gstreamer::ElementFactory::make("capsfilter")
        .property("caps", held(video.unit()))
        .build()?;
    let beginning = Arc::default();
    let picture = Arc::clone(&span);
    taken(&encoder, span, closed, &beginning)?;
    let way = held_way(whose, queue, captured)?;
    way.copied
        .iter()
        .for_each(|copied| owned_at(whose, copied, Uncopied::posted()));
    let (mut frames, entry) = (way.elements, way.entry);
    frames.extend([holding, encoder]);
    frames.extend(parser);
    frames.extend([buffered, muxer.clone(), file.clone()]);
    bin.add_many(&frames)?;
    gstreamer::Element::link_many(&frames)?;
    if let Some(microphone) = microphone {
        let held = sound_branch(&bin, microphone, video, &muxer, picture, &beginning)?;
        beginning
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .blocked = Some(held);
    }
    let ghost = shielding(&entry)?;
    bin.add_pad(&ghost)?;
    // Whether anything reached the file.
    let written = Arc::new(AtomicBool::new(false));
    let reaching = Arc::clone(&written);
    file.static_pad("sink")
        .ok_or(Error::Malformed("recording's file sink"))?
        .add_probe(gstreamer::PadProbeType::BUFFER, move |_, _| {
            reaching.store(true, Ordering::SeqCst);
            gstreamer::PadProbeReturn::Remove
        });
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
    Ok((bin, ghost, written))
}

/// The way a branch that holds frames brings them from the camera's tee
/// to what it feeds: its pad the tee feeds, its elements in order, and the
/// pad a lent frame is copied at.
#[derive(Debug)]
struct Way {
    /// The pad the tee feeds.
    entry: gstreamer::Pad,
    /// Its elements, in the order they are linked.
    elements: Vec<gstreamer::Element>,
    /// Where each frame is copied as it passes ([`owned_at`]): where the
    /// camera's frames are lent alone.
    copied: Option<gstreamer::Pad>,
}

/// The one way of every branch that holds frames, whose they being
/// `whose`: `queue` first, `converting` behind it on the queue's thread --
/// whichever unit converts, so that no conversion, no upload to the
/// graphics processor and no turn holds the camera's thread -- and a lent
/// frame ([`Frames::Lent`]) copied as it enters the queue, the one copy,
/// the memcpy alone on the camera's thread (the coordinator's ruling of
/// 2026-12-30 on cameraheldframe's review, findings 2 and 3).
///
/// # Errors
///
/// Where the queue has no sink pad.
fn held_way(
    whose: Frames,
    queue: gstreamer::Element,
    converting: Vec<gstreamer::Element>,
) -> Result<Way, Error> {
    let entry = queue
        .static_pad("sink")
        .ok_or(Error::Malformed("branch's queue"))?;
    let copied = (whose == Frames::Lent).then(|| entry.clone());
    let mut elements = vec![queue];
    elements.extend(converting);
    Ok(Way {
        entry,
        elements,
        copied,
    })
}

/// How a recording's sound and picture begin together: the sound is held
/// until the picture begins, and the picture begins no earlier than the
/// sound's first sample. A frame reaches the branch a while after it was
/// taken, so that the first can be older than the microphone's first
/// sample, and `WebM`'s muxer counts its time from the first buffer it is
/// handed, the sound's: a picture begun before its sound lost its first
/// frames from the file (2026-12-25, a fifth of a second). A microphone
/// that sends nothing for [`STALL_FLOOR`] of the picture's time is taken
/// for one that sends nothing at all: the picture begins without it, as a
/// branch never waits for its sound.
#[derive(Debug, Default)]
struct Beginning {
    /// The time of the microphone's first sample, once it sent one.
    sound: Option<gstreamer::ClockTime>,
    /// The time of the first frame the encoder was handed, taken or not.
    offered: Option<gstreamer::ClockTime>,
    /// The pad the sound is blocked at until the picture begins, and its
    /// block: none for a video without sound, or once the picture began.
    blocked: Option<(gstreamer::Pad, gstreamer::PadProbeId)>,
}

/// Counts the video's frames in `span` as `encoder` takes them
/// ([`Pipeline::recorded`]): the queue before it drops frames. Where the
/// video records sound, the frames that end before its first sample are
/// dropped uncounted, and the first counted lets the sound go on
/// ([`Beginning`]), as does the end of a picture that took none. A
/// recording `closed` before its first frame takes none.
fn taken(
    encoder: &gstreamer::Element,
    span: Arc<Mutex<Option<Span>>>,
    closed: Arc<AtomicBool>,
    beginning: &Arc<Mutex<Beginning>>,
) -> Result<(), Error> {
    let taking = encoder
        .static_pad("sink")
        .ok_or(Error::Malformed("recording's encoder"))?;
    let begins = Arc::clone(beginning);
    taking.add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
        let frame = info.buffer();
        let at = frame.and_then(|frame| frame.pts());
        let ends = at.map(|at| {
            at + frame
                .and_then(|frame| frame.duration())
                .unwrap_or(gstreamer::ClockTime::ZERO)
        });
        let mut beginning = begins.lock().unwrap_or_else(PoisonError::into_inner);
        let (blocked, sound) = (beginning.blocked.is_some(), beginning.sound);
        if withheld(blocked, &mut beginning.offered, sound, at, ends)
            || !counted(&span, &closed, at)
        {
            return gstreamer::PadProbeReturn::Drop;
        }
        let blocked = beginning.blocked.take();
        drop(beginning);
        sound_begun(blocked);
        gstreamer::PadProbeReturn::Ok
    });
    let ends = Arc::clone(beginning);
    taking.add_probe(gstreamer::PadProbeType::EVENT_DOWNSTREAM, move |_, info| {
        if let Some(gstreamer::PadProbeData::Event(event)) = &info.data
            && event.type_() == gstreamer::EventType::Eos
        {
            let blocked = ends
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .blocked
                .take();
            sound_begun(blocked);
        }
        gstreamer::PadProbeReturn::Ok
    });
    Ok(())
}

/// Whether the frame from `at` to `ends` is withheld from the encoder
/// while the sound is `blocked` ([`Beginning`]): one that ends before the
/// sound's first sample, at `sound`, or any before that sample came --
/// unless the microphone sent nothing for [`STALL_FLOOR`] of the picture's
/// time since the first frame `offered`, which a frame with a time sets.
fn withheld(
    blocked: bool,
    offered: &mut Option<gstreamer::ClockTime>,
    sound: Option<gstreamer::ClockTime>,
    at: Option<gstreamer::ClockTime>,
    ends: Option<gstreamer::ClockTime>,
) -> bool {
    let (true, Some(at)) = (blocked, at) else {
        return false;
    };
    let first = *offered.get_or_insert(at);
    let floor = gstreamer::ClockTime::from_nseconds(
        u64::try_from(STALL_FLOOR.as_nanos()).unwrap_or(u64::MAX),
    );
    match (sound, ends) {
        (None, Some(_)) => at.saturating_sub(first) < floor,
        (Some(sound), Some(ends)) => ends <= sound,
        (_, None) => false,
    }
}

/// Counts the frame `at` in `span`, unless the recording was `closed`
/// before its first ([`Pipeline::stop_recording`]): whether it is counted.
fn counted(
    span: &Mutex<Option<Span>>,
    closed: &AtomicBool,
    at: Option<gstreamer::ClockTime>,
) -> bool {
    let mut span = span.lock().unwrap_or_else(PoisonError::into_inner);
    let refused = span.is_none() && closed.load(Ordering::SeqCst);
    if !refused {
        *span = Some(Span::with(*span, at));
    }
    !refused
}

/// The sound of `microphone` in `bin`, encoded in `video`'s profile for
/// `muxer`, begun with the picture `picture` counts ([`Beginning`]): its
/// first sample's time told to `beginning`, held behind its queue's pad
/// until the picture begins, and what came before the picture's first
/// frame dropped then (2026-12-25: a video whose encoder started for
/// 0.9 s while its queue dropped the frames it was fed began its sound
/// 0.9 s before its picture). The queue gives up its oldest sound only
/// beyond its bytes (`GStreamer`'s 10 MB, half a minute of a microphone's
/// sound), so that the microphone is never held back; a bound of time
/// would count from the pipeline's start until the first sample left it.
/// The pad and its block are returned.
fn sound_branch(
    bin: &gstreamer::Bin,
    microphone: &gstreamer::Element,
    video: &recording::Recording,
    muxer: &gstreamer::Element,
    picture: Arc<Mutex<Option<Span>>>,
    beginning: &Arc<Mutex<Beginning>>,
) -> Result<(gstreamer::Pad, gstreamer::PadProbeId), Error> {
    let heard = gstreamer::ElementFactory::make("queue")
        .property_from_str("leaky", "downstream")
        .property("max-size-buffers", 0_u32)
        .property("max-size-time", 0_u64)
        .build()?;
    let sound = gstreamer::ElementFactory::make("audioconvert").build()?;
    let resample = gstreamer::ElementFactory::make("audioresample").build()?;
    let voiced = configured(video.sound.encoder(), &video.sound_settings())?;
    let sounded = gstreamer::ElementFactory::make("queue").build()?;
    bin.add_many([microphone, &heard, &sound, &resample, &voiced, &sounded])?;
    gstreamer::Element::link_many([
        microphone, &heard, &sound, &resample, &voiced, &sounded, muxer,
    ])?;
    let first = Arc::clone(beginning);
    heard
        .static_pad("sink")
        .ok_or(Error::Malformed("recording's sound queue"))?
        .add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
            let at = info
                .buffer()
                .and_then(|heard| heard.pts())
                .unwrap_or(gstreamer::ClockTime::ZERO);
            first
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .sound
                .get_or_insert(at);
            gstreamer::PadProbeReturn::Remove
        });
    let held = heard
        .static_pad("src")
        .ok_or(Error::Malformed("recording's sound queue"))?;
    // Its samples are held, not its events: a microphone whose stream's
    // first events were held sent no sample until they went on
    // (2026-12-25: none within 30 s once the picture waited for the
    // sound), as what it asks of the elements after it before its first
    // sample waits behind them in the queue.
    let block = held
        .add_probe(
            gstreamer::PadProbeType::BLOCK | gstreamer::PadProbeType::BUFFER,
            |_, _| gstreamer::PadProbeReturn::Ok,
        )
        .ok_or(Error::Malformed("recording's sound queue"))?;
    sound
        .static_pad("sink")
        .ok_or(Error::Malformed("recording's sound"))?
        .add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
            let heard = info.buffer().map(|heard| (heard.pts(), heard.duration()));
            let begun = *picture.lock().unwrap_or_else(PoisonError::into_inner);
            sample_taken(heard, begun)
        });
    Ok((held, block))
}

/// What becomes of a sample `heard` -- its time and how long it lasts --
/// once the sound went on, the picture `begun` with the frames its encoder
/// took: of a picture that ended without a frame (none), dropped; one that
/// ends before the picture's first frame's time, dropped; one without a
/// time, passed; the first after the picture's beginning passed, and the
/// probe removed with it.
fn sample_taken(
    heard: Option<(Option<gstreamer::ClockTime>, Option<gstreamer::ClockTime>)>,
    begun: Option<Span>,
) -> gstreamer::PadProbeReturn {
    let Some((at, lasting)) = heard else {
        return gstreamer::PadProbeReturn::Ok;
    };
    let first = begun.map(|span| span.times.map(|(first, _)| first));
    match (first, at) {
        (None, _) => gstreamer::PadProbeReturn::Drop,
        (Some(Some(first)), Some(at))
            if at + lasting.unwrap_or(gstreamer::ClockTime::ZERO) <= first =>
        {
            gstreamer::PadProbeReturn::Drop
        }
        (Some(_), None) => gstreamer::PadProbeReturn::Ok,
        (Some(_), Some(_)) => gstreamer::PadProbeReturn::Remove,
    }
}

/// Lets a recording's sound go on, `blocked` at its pad until the picture
/// began or ended -- nothing where it went on already, or the video
/// records none. A sound taken away before blocks no more either: a pad
/// that is deactivated lets its blocked thread go.
fn sound_begun(blocked: Option<(gstreamer::Pad, gstreamer::PadProbeId)>) {
    if let Some((pad, block)) = blocked {
        pad.remove_probe(block);
    }
}

/// The caps the frames are held in on their way to a recording's encoder
/// of `unit`: a processor's encoder is handed its format for the whole
/// video ([`recording::PROCESSOR_FORMAT`]); the card's post-processor hands
/// its encoder its own surfaces, held in nothing.
fn held(unit: Unit) -> gstreamer::Caps {
    if unit == Unit::Processor {
        gstreamer::Caps::builder("video/x-raw")
            .field("format", recording::PROCESSOR_FORMAT)
            .build()
    } else {
        gstreamer::Caps::new_any()
    }
}

/// The pad the tee feeds a recording's branch on, whose first element's
/// pad is `entry`. The tee hears no failure of the branch's: it is the
/// recording's, said on the bus by the branch once, as it comes, and never
/// the camera's stream's, which the viewfinder shows on ([`shielded`]).
fn shielding(entry: &gstreamer::Pad) -> Result<gstreamer::GhostPad, Error> {
    let told = AtomicBool::new(false);
    Ok(gstreamer::GhostPad::builder_with_target(entry)?
        .chain_function(move |pad, parent, buffer| {
            shielded(
                gstreamer::ProxyPad::chain_default(pad, parent, buffer),
                |error| {
                    let first = !told.swap(true, Ordering::SeqCst);
                    first.then(|| branch_failed(parent, error));
                },
            )
        })
        .build())
}

/// What the tee hears of a buffer a recording's branch took: a failure of
/// the branch's way -- caps it cannot negotiate, an element's error -- as
/// taken, so that the camera's stream goes on, the failure handed to
/// `fail`, which says it on the bus: a queue in the branch says it only
/// once a later event reaches it, and the camera's source, which would
/// say it, never hears it. A flushing, an end and a pad not linked are
/// passed on as they are.
///
/// # Errors
///
/// The flushing, end or unlinked pad of `result`, passed on.
pub fn shielded(
    result: Result<gstreamer::FlowSuccess, gstreamer::FlowError>,
    fail: impl FnOnce(gstreamer::FlowError),
) -> Result<gstreamer::FlowSuccess, gstreamer::FlowError> {
    match result {
        Err(
            error @ (gstreamer::FlowError::NotNegotiated
            | gstreamer::FlowError::Error
            | gstreamer::FlowError::NotSupported),
        ) => {
            fail(error);
            Ok(gstreamer::FlowSuccess::Ok)
        }
        other => other,
    }
}

/// Says on the bus that the recording's branch `parent` failed by
/// `error`, from the branch, which the pipeline's watch takes as the
/// recording's failure.
fn branch_failed(parent: Option<&gstreamer::Object>, error: gstreamer::FlowError) {
    let branch = parent.and_then(|parent| parent.downcast_ref::<gstreamer::Element>());
    let message = gstreamer::message::Error::builder_from_error(flow_failure(error))
        .src_if_some(branch)
        .build();
    let _ = branch.map(|branch| branch.post_message(message));
}

/// The error a branch whose flow failed by `error` is said by: GStreamer's
/// code for the flow's reason -- caps the elements did not agree on
/// `GST_CORE_ERROR_NEGOTIATION`, an operation an element does not support
/// `GST_CORE_ERROR_NOT_IMPLEMENTED`, any other `GST_STREAM_ERROR_FAILED`
/// --, since the journal says an error of GStreamer's by its code alone;
/// the flow's words in its text, for the window.
fn flow_failure(error: gstreamer::FlowError) -> glib::Error {
    let said = format!(
        "the recording's branch failed: {}",
        atomos_error::said(&error)
    );
    match error {
        gstreamer::FlowError::NotNegotiated => {
            glib::Error::new(gstreamer::CoreError::Negotiation, &said)
        }
        gstreamer::FlowError::NotSupported => {
            glib::Error::new(gstreamer::CoreError::NotImplemented, &said)
        }
        _ => glib::Error::new(gstreamer::StreamError::Failed, &said),
    }
}

/// The branch that reads QR codes from frames under `fed` ([`fed`]), whose
/// they being `frames`, in the order it is linked from the tee: a valve,
/// closed but while codes are read -- closed, it still hands on the
/// stream's sticky events, its end among them, without which the
/// pipeline, waiting for every sink's end, would never say the camera's
/// stream ended --, each frame it lets in copied as it leaves it where
/// the camera's are lent ([`owned_at`]); a queue that keeps one frame
/// and drops the rest; at most [`READINGS`] frames a second; the
/// [`downloader`] where the frames lie in another memory than the
/// system's, behind the valve and the rate, so that no frame is brought to
/// system memory but one read; the frame's luminance, scaled down to
/// [`LONGEST_SIDE_READ`] a side where it is larger -- a caps filter that
/// bounds each side and holds the pixels square, which `videoscale`
/// fixates to the largest size within the bounds that keeps the frame's
/// aspect, and passes a frame within them untouched; and a sink,
/// [`CODES`], that hands each frame to [`read_frame`] on the queue's
/// thread, saying why a frame or a code went unread to `reasons`. The
/// camera is never asked to negotiate again by it: the caps filter drops
/// every such request ([`Pipeline::new`]).
fn codes_branch(
    fed: &gstreamer::CapsRef,
    frames: Frames,
    reasons: &Arc<Mutex<Reasons>>,
) -> Result<Vec<gstreamer::Element>, Error> {
    let valve = gstreamer::ElementFactory::make("valve")
        .property("drop", true)
        .property_from_str("drop-mode", "forward-sticky-events")
        .build()?;
    // The frames the valve lets in are copied as they leave it, a camera's
    // lent ones, before the queue holds them.
    owned_at(
        frames,
        &valve
            .static_pad("src")
            .ok_or(Error::Malformed("codes' valve"))?,
        uncopied_for_codes(reasons),
    );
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
    let scale = gstreamer::ElementFactory::make("videoscale").build()?;
    let side = gstreamer::IntRange::new(1, LONGEST_SIDE_READ);
    let luminance = gstreamer::ElementFactory::make("capsfilter")
        .property(
            "caps",
            gstreamer::Caps::builder("video/x-raw")
                .field("format", "GRAY8")
                .field("width", side)
                .field("height", side)
                .field("pixel-aspect-ratio", gstreamer::Fraction::new(1, 1))
                .build(),
        )
        .build()?;
    let sink = gstreamer::ElementFactory::make("fakesink")
        .name(CODES)
        .property("signal-handoffs", true)
        .property("sync", false)
        .property("async", false)
        .build()?;
    let said = Arc::clone(reasons);
    sink.connect("handoff", false, move |values| {
        handed(values, &said);
        None
    });
    branch.extend([convert, scale, luminance, sink]);
    Ok(branch)
}

/// What the codes' branch does with a lent frame it could not copy
/// ([`Uncopied`]): a frame not read, said to `reasons` as the reader says
/// one it could not map.
fn uncopied_for_codes(reasons: &Arc<Mutex<Reasons>>) -> Uncopied {
    let unread = Arc::clone(reasons);
    Uncopied::said_by(move |_, error| {
        let _ = unread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .say(&Unread::Unmapped(error.clone()));
    })
}

/// What the codes' sink hands over with each frame, its `handoff`: the
/// sink, the frame and the pad it arrived at, each read where it is
/// there; why a frame or a code went unread is said to `reasons`.
pub fn handed(values: &[glib::Value], reasons: &Mutex<Reasons>) {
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
        read_frame(&sink, &buffer, &pad, reasons);
    }
}

/// Reads the QR codes in `buffer`, a frame arriving at `sink`'s `pad`,
/// and posts each one read on `sink`'s bus ([`Read::structure`]); a frame
/// that cannot be read, a code found and not read and one whose text does
/// not convert are said to `reasons`.
fn read_frame(
    sink: &gstreamer::Element,
    buffer: &gstreamer::BufferRef,
    pad: &gstreamer::Pad,
    reasons: &Mutex<Reasons>,
) {
    let say = |unread: &Unread| {
        reasons
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .say(unread);
    };
    let codes = match codes_of(buffer, pad.current_caps()) {
        Ok(codes) => codes,
        Err(unread) => {
            say(&unread);
            return;
        }
    };
    for code in codes {
        let read = code.map_err(Unread::Code).and_then(|code| {
            Ok(Read {
                text: codes::text(&code.payload)?,
                part: code.part,
            })
        });
        match read {
            Ok(read) => {
                let _ = sink.post_message(
                    gstreamer::message::Application::builder(read.structure())
                        .src(sink)
                        .build(),
                );
            }
            Err(unread) => say(&unread),
        }
    }
}

/// Every QR code found in `buffer`, a frame under `caps`, each read or why
/// it was not. The frame's luminance is its first plane -- a frame of
/// `GRAY8` has no other --, its rows at the stride and from the offset the
/// frame's video meta says, or its caps where it has none
/// (`gst_video_frame_map`).
///
/// # Errors
///
/// [`Unread::Uncapped`] without caps of a video frame,
/// [`Unread::Unmapped`] where the buffer is not the frame they say or its
/// rows at its stride are more bytes than a plane is mapped as, and
/// [`Unread::Refused`] for a frame the reader does not take -- one whose
/// rows run upwards, a negative stride, among them, as shorter than a
/// row. The stride is checked before the plane is mapped: `GStreamer`'s
/// binding takes a plane's length as its stride times its rows in 32 bits
/// (`plane_buffer_info`), which a negative stride or one past them
/// overflows.
fn codes_of(
    buffer: &gstreamer::BufferRef,
    caps: Option<gstreamer::Caps>,
) -> Result<Vec<Result<atomos_qr::Code, atomos_qr::Error>>, Unread> {
    let caps = caps
        .ok_or_else(|| {
            glib::BoolError::new("the frame has no caps", file!(), module_path!(), line!())
        })
        .map_err(Unread::Uncapped)?;
    let info = gstreamer_video::VideoInfo::from_caps(&caps).map_err(Unread::Uncapped)?;
    let frame = gstreamer_video::VideoFrameRef::from_buffer_ref_readable(buffer, &info)
        .map_err(Unread::Unmapped)?;
    let side = |pixels: u32| usize::try_from(pixels).unwrap_or(usize::MAX);
    let width = side(frame.width());
    let stride = frame.plane_stride().first().copied().unwrap_or(0);
    // A negative stride, rows running upwards, is read as none: shorter
    // than any row.
    let bytes = usize::try_from(stride).unwrap_or(0);
    if bytes < width {
        return Err(Unread::Refused(atomos_qr::Refused::StrideShorterThanRow {
            stride: bytes,
            width,
        }));
    }
    let rows = frame.plane_height(0);
    if u32::try_from(stride)
        .ok()
        .and_then(|stride| stride.checked_mul(rows))
        .is_none()
    {
        return Err(Unread::Unmapped(glib::BoolError::new(
            format!(
                "{rows} rows at a stride of {stride} bytes are more bytes than a plane is mapped as"
            ),
            file!(),
            module_path!(),
            line!(),
        )));
    }
    let pixels = frame.plane_data(0).map_err(Unread::Unmapped)?;
    let image = atomos_qr::Grey::new(width, side(frame.height()), bytes, pixels)
        .map_err(Unread::Refused)?;
    Ok(atomos_qr::read(&image))
}

/// The element `name` with `settings`, each a property's name and its
/// value as `GStreamer` reads it from text (the catalogue's,
/// [`atomos_encoding::recording::Recording::settings`]): one way for every
/// encoder, whichever library it drives.
///
/// # Errors
///
/// Where the element is not installed, or has no property of a setting
/// that can be written once it is made, or takes not its value.
pub fn configured(
    name: &'static str,
    settings: &[(&'static str, String)],
) -> Result<gstreamer::Element, Error> {
    use gstreamer::prelude::GstValueExt as _;
    let element = gstreamer::ElementFactory::make(name).build()?;
    for (property, value) in settings {
        let unset = || Error::Unset {
            element: name,
            property,
            value: value.clone(),
        };
        let spec = element
            .find_property(property)
            .filter(|spec| {
                let flags = spec.flags();
                flags.contains(glib::ParamFlags::WRITABLE)
                    && !flags.contains(glib::ParamFlags::CONSTRUCT_ONLY)
            })
            .ok_or_else(unset)?;
        let read = glib::Value::deserialize_with_pspec(value, &spec).map_err(|_| unset())?;
        element.set_property_from_value(property, &read);
    }
    Ok(element)
}

/// Whether the graphics processor turns frames by `orientation` on the
/// way to its encoder: always where they need no turn, and otherwise where
/// VA-API's post-processor turns by it ([`turns_by`]). Where it cannot, a
/// turned camera's video is recorded on the processor, which turns every
/// frame.
#[must_use]
pub fn turns_on_card(orientation: Orientation) -> bool {
    orientation == Orientation::default() || turns_by(POST_PROCESSOR, orientation)
}

/// Whether the graphics card records videos: not while the crash its
/// encoder met on the test laptop is unexplained (roadmap M22.753) -- a
/// crash loses more than the video an encoder that writes nothing loses.
/// Every row of the card needs its post-processor ([`recordable`]), so
/// that this one value takes them all out of the Camera's choice and its
/// preferences alike. A hold on decision 0330's "the card first" (dated
/// 2026-12-30 there), a fault being mended, not a change of it: M22.753's
/// closing step deletes this constant and the branches it leaves dead.
const CARD_RECORDS: bool = false;

/// Whether a recording may use the element `name` where the graphics
/// processor turns a camera's frames as `turns` says ([`turns_on_card`]):
/// `GStreamer` has it, and the card's post-processor is used only where the
/// card records -- not yet, roadmap M22.753 -- and it turns them. The Camera's
/// recording and its preferences judge the machine by this one rule; a
/// person's format that only the card records is kept as chosen, and the
/// video is recorded in the processor's first format meanwhile.
#[must_use]
pub fn recordable(name: &str, turns: bool) -> bool {
    let card = turns && CARD_RECORDS;
    gstreamer::ElementFactory::find(name).is_some() && (card || name != POST_PROCESSOR)
}

/// Whether the element `name` turns frames by `orientation`: `GStreamer`
/// has it, it has a `video-direction`, and, ready -- VA-API's
/// post-processor with its driver open --, it keeps the direction it is
/// set to. VA-API's post-processor puts back a direction its driver does
/// not turn or mirror by: it is there, and does not turn.
#[must_use]
pub fn turns_by(name: &str, orientation: Orientation) -> bool {
    kept_direction(name, orientation).unwrap_or(false)
}

/// Whether the element `name`, ready, keeps the `video-direction` of
/// `orientation`; nothing where it has no such element or property.
fn kept_direction(name: &str, orientation: Orientation) -> Option<bool> {
    use gstreamer::prelude::GstValueExt as _;
    const DIRECTION: &str = "video-direction";
    let element = gstreamer::ElementFactory::make(name).build().ok()?;
    let spec = element.find_property(DIRECTION)?;
    let wanted = glib::Value::deserialize_with_pspec(orientation.word(), &spec).ok()?;
    let ready = element.set_state(gstreamer::State::Ready).is_ok();
    element.set_property_from_value(DIRECTION, &wanted);
    let kept =
        ready && element.property_value(DIRECTION).serialize().ok() == wanted.serialize().ok();
    let _ = element.set_state(gstreamer::State::Null);
    Some(kept)
}

/// Whether a decoder the machine plays with takes `codec`: a decoder of
/// video that `GStreamer`'s registry ranks for players to choose, as
/// `decodebin3` -- which `playbin3` and `GstPlay` decode through -- chooses
/// one. A decoder the image ranks out of every player's choice (libvpx's,
/// atomos-modules' `media`, R22.18) plays nothing here, and neither does
/// one that takes only the codec's streams with an alpha channel
/// (`vp9alphadecodebin`), which a camera's video never has.
#[must_use]
pub fn plays(codec: VideoCodec) -> bool {
    let caps = gstreamer::Caps::builder(codec.caps())
        .field("codec-alpha", false)
        .build();
    gstreamer::ElementFactory::factories_with_type(
        gstreamer::ElementFactoryType::DECODER | gstreamer::ElementFactoryType::MEDIA_VIDEO,
        gstreamer::Rank::MARGINAL,
    )
    .iter()
    .any(|factory| factory.can_sink_any_caps(&caps))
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

/// The elements that bring a capture's frames, under `caps`, to the
/// encoder of `unit` and turn them by `orientation`: for the graphics
/// processor's, VA-API's post-processor, which takes frames of every
/// memory, hands the encoder its own and turns them on the card; for the
/// processor's, [`downloader`]'s step where one is needed, a conversion
/// where the encoder takes another format, and the turn.
///
/// # Errors
///
/// Where an element is missing: `vapostproc` for the graphics processor's
/// frames where the machine has no VA plugin.
pub fn captured(
    caps: &gstreamer::CapsRef,
    orientation: Orientation,
    unit: Unit,
) -> Result<Vec<gstreamer::Element>, Error> {
    if unit == Unit::Graphics {
        let direction = if orientation == Orientation::default() {
            Vec::new()
        } else {
            vec![("video-direction", orientation.word().to_owned())]
        };
        return Ok(vec![configured(POST_PROCESSOR, &direction)?]);
    }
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
        // The sink keeps none of the camera's buffers besides the one it
        // shows: a picture is a copy of its own (`Owned`).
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
            Happened::Unphotographed(written.path.clone(), Failure::Foreign(error.error()))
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
mod tests;
