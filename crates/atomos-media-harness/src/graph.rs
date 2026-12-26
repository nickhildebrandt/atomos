// SPDX-License-Identifier: Apache-2.0

//! The GStreamer graphs the media claims run, built element by element
//! from the catalogue's elements (convertdesign §8.3's
//! transcode graph), never parsed from a launch line: a file's facts read
//! by its demuxer and parser alone; a file decoded, converted and encoded
//! by the card or the processor, whole or in one warmed window, timed by
//! the wall clock, the process's processor time and the processor
//! package's energy; and an encoded file decoded beside its source for
//! XPSNR.
//!
//! On the card the frames stay in its memory from the decoder through
//! `vapostproc` to the encoder (`video/x-raw(memory:VAMemory)`), as the
//! converting graph keeps them; on the processor FFmpeg's decoders,
//! `videoconvertscale` and the software encoders.

use std::path::Path;
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use atomos_hardware_harness::energy::Reading;
use atomos_hardware_harness::machine::{self, Machine};
use gstreamer::glib;
use gstreamer::prelude::*;
use gstreamer_video::prelude::*;

use crate::encoders::{Codec, Worker};
use crate::estimate::Window;
use crate::xpsnr::{self, Format, Picture, Xpsnr};

/// How long a judgement waits for one decoded frame before it asks the
/// bus why none came.
pub const FRAME_WAIT: Duration = Duration::from_mins(1);

/// A judgement that compared no frame at all.
const NO_FRAMES: Error = Error::Unpaired {
    source_frames: 0,
    encoded: 0,
};

/// Why a graph did not give its answer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// GStreamer did not start.
    #[error("GStreamer did not start")]
    Started(#[source] glib::Error),
    /// None of the factories is in the machine's registry.
    #[error("the machine has none of {0}")]
    Missing(String),
    /// An element or a link was refused.
    #[error("the graph was not built: {0}")]
    Built(String),
    /// A graph of no stage.
    #[error("the graph has no stage")]
    Empty,
    /// A decoded frame whose caps, buffer or planes do not read.
    #[error("a decoded frame could not be read")]
    Frame,
    /// An element does not take a setting.
    #[error("{factory} does not take {property}={value}")]
    Setting {
        /// The element.
        factory: String,
        /// The property.
        property: String,
        /// The value.
        value: String,
    },
    /// The file has no stream of a codec the graphs read.
    #[error("{0} holds no H.264, HEVC or AV1 video")]
    Unread(String),
    /// An element said an error.
    #[error("{element} said: {message}")]
    Stream {
        /// Which element.
        element: String,
        /// What it said, with its debug text.
        message: String,
    },
    /// The graph did not end within its time.
    #[error("the graph did not end within {0} s")]
    Unfinished(u64),
    /// The two streams of a judgement did not pair frame for frame.
    #[error("the encoded file has {encoded} frames where its source has {source_frames}")]
    Unpaired {
        /// The source's frames read.
        source_frames: u64,
        /// The encoded file's.
        encoded: u64,
    },
    /// A frame XPSNR cannot measure.
    #[error("a frame was not measured")]
    Measured(#[from] xpsnr::Error),
}

/// What a file is, as its demuxer and parser say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// Its video's codec.
    pub codec: Codec,
    /// The picture's width.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// Frames a second, as a fraction.
    pub rate: (i32, i32),
    /// Bits a luma sample.
    pub depth: u32,
    /// The colorimetry the parser read, `bt709` or `bt2100-pq`, where it
    /// read one.
    pub colorimetry: Option<String>,
    /// The first frame's presentation time, in nanoseconds.
    pub start: u64,
    /// From the first frame's presentation to the last's end.
    pub duration: u64,
    /// Every packet's presentation time and bytes, in the order demuxed.
    pub packets: Vec<(u64, u64)>,
}

impl Facts {
    /// The source's bytes presented from `from` to `to`, nanoseconds of
    /// the clip.
    #[must_use]
    pub fn bytes_between(&self, from: u64, to: u64) -> u64 {
        self.packets
            .iter()
            .filter(|(at, _)| (self.start + from..self.start + to).contains(at))
            .map(|(_, bytes)| bytes)
            .sum()
    }

    /// The source's frames presented from `from` to `to`, nanoseconds of
    /// the clip.
    #[must_use]
    pub fn frames_between(&self, from: u64, to: u64) -> u64 {
        let presented = self
            .packets
            .iter()
            .filter(|(at, _)| (self.start + from..self.start + to).contains(at))
            .count();
        u64::try_from(presented).unwrap_or(u64::MAX)
    }

    /// Whole frames a second, as XPSNR's reference truncates the rate.
    #[must_use]
    pub fn whole_rate(&self) -> u32 {
        let (numerator, denominator) = self.rate;
        u32::try_from(numerator.checked_div(denominator).unwrap_or(0)).unwrap_or(0)
    }
}

/// What one graph measured.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Measured {
    /// The encoded bytes presented inside the window, or all of them.
    pub bytes: u64,
    /// Frames out of the graph's last element.
    pub frames: u64,
    /// The wall clock's time, from the graph's start to its end.
    pub wall: u64,
    /// The program's processor time over it, where the clock was read.
    pub processor: Option<u64>,
    /// The processor package's energy over it, in microjoules, where the
    /// machine counts it (RAPL).
    pub energy: Option<u64>,
    /// What it could not measure, and why: a sentence each, for the
    /// evidence, since an absent figure is never recorded as nought.
    pub missing: Vec<String>,
    /// The caps the encoder took its frames in, or the last element's.
    pub caps: String,
}

/// One graph to run: a file decoded on a side, converted to a size,
/// and encoded -- or decoded alone.
#[derive(Debug, Clone)]
pub struct Job<'a> {
    /// The file.
    pub path: &'a Path,
    /// What it is.
    pub facts: &'a Facts,
    /// The side that decodes and converts.
    pub worker: &'a Worker,
    /// The encoder, its codec and its settings; none to decode alone.
    pub encoder: Option<Encoding>,
    /// The size frames are converted to; none to keep the source's.
    pub size: Option<(u32, u32)>,
    /// The converter's settings: the card's tone mapping.
    pub converter: Vec<(&'static str, String)>,
    /// Only this window, warmed from its start; none for the whole file.
    pub window: Option<Window>,
    /// Where the encoded stream is written, in Matroska; none to count it
    /// alone.
    pub output: Option<&'a Path>,
}

/// An encoder of a graph: its factory, what it writes, and its settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoding {
    /// The element's factory.
    pub factory: String,
    /// What it writes.
    pub codec: Codec,
    /// Its properties, as GStreamer reads them from text.
    pub settings: Vec<(&'static str, String)>,
}

/// The process's one lock on its graphs' changes of state.
///
/// SVT-AV1 before 4.0.0 keeps one table of the machine's processor groups
/// for every encoder of a process (`lp_group` in its `enc_handle.c`): each
/// encoder's handle, as it is made, clears the table and fills it from
/// `/proc/cpuinfo`; each, as it ends, frees it and leaves it null -- and
/// neither holds a lock. GStreamer's `svtav1enc` (1.26, and its main
/// branch on 2026-12-26) makes its handle as the element goes from NULL to
/// READY and ends it on the way back, guarding `svt_av1_enc_init` alone.
/// Two graphs changing state at once on two threads then write through a
/// table another has freed: Debian 13's 2.3.0 ended the claims' test
/// program by `SIGSEGV` in 2 of 35 runs, at `enc_handle.c:234` with the
/// table null (measurement 0413). So every change of state this program
/// asks of a graph is made under this lock ([`changed`]), and no two
/// elements of a process open or close at once, whatever library an
/// element holds. (A bin's own changes on a streaming thread, as
/// `sync_children_states` in a demuxer's pad's arrival or an asynchronous
/// PAUSED to PLAYING, run outside it; none of them opens or closes an
/// encoder.) The lock is not re-entrant: nothing called while it is held
/// -- a bus's synchronous handler, a pad's callback -- may call
/// [`changed`].
static CHANGING: Mutex<()> = Mutex::new(());

/// `element` brought to `state` under the process's one lock on its graphs'
/// changes of state (SVT-AV1 before 4.0.0 shares one table between its
/// encoders unguarded: measurement 0413): the one way a graph of this
/// program changes its state.
///
/// # Errors
///
/// GStreamer's refusal of the change.
pub fn changed(
    element: &impl IsA<gstreamer::Element>,
    state: gstreamer::State,
) -> Result<gstreamer::StateChangeSuccess, gstreamer::StateChangeError> {
    let _changing = CHANGING.lock().unwrap_or_else(PoisonError::into_inner);
    element.set_state(state)
}

/// GStreamer started once for the program.
///
/// # Errors
///
/// [`Error::Started`] where it does not.
pub fn started() -> Result<(), Error> {
    gstreamer::init().map_err(Error::Started)
}

/// The first of `factories` the registry has.
///
/// # Errors
///
/// [`Error::Missing`] where it has none.
pub fn found(factories: &[&str]) -> Result<String, Error> {
    factories
        .iter()
        .find(|factory| gstreamer::ElementFactory::find(factory).is_some())
        .map(|factory| (*factory).to_owned())
        .ok_or_else(|| Error::Missing(factories.join(", ")))
}

/// The rate-control modes `factory`'s element lists, by their names: its
/// driver's own on the card; none where it has no such property.
///
/// # Errors
///
/// [`Error::Built`] where the element is not made.
pub fn rate_modes(factory: &str) -> Result<Vec<String>, Error> {
    listed(factory, "rate-control")
}

/// The values `factory`'s element lists for its enumerated `property`, by
/// their names; none where it has no such property.
///
/// # Errors
///
/// [`Error::Built`] where the element is not made.
pub fn listed(factory: &str, property: &str) -> Result<Vec<String>, Error> {
    let element = made(factory)?;
    Ok(element
        .find_property(property)
        .and_then(|spec| spec.downcast::<glib::ParamSpecEnum>().ok())
        .map_or_default(|spec| {
            spec.enum_class()
                .values()
                .iter()
                .map(|value| value.nick().to_owned())
                .collect()
        }))
}

/// Whether `factory`'s element has `property`: the card's tone mapping
/// is a property its driver offers or not.
///
/// # Errors
///
/// [`Error::Built`] where the element is not made.
pub fn offers(factory: &str, property: &str) -> Result<bool, Error> {
    Ok(made(factory)?.find_property(property).is_some())
}

/// What GStreamer refused while a graph was built or started, with every
/// cause under it.
fn built(error: impl std::error::Error) -> Error {
    Error::Built(atomos_error::said(&error))
}

/// An element of `factory`.
fn made(factory: &str) -> Result<gstreamer::Element, Error> {
    gstreamer::ElementFactory::make(factory)
        .build()
        .map_err(|error| Error::Built(format!("{factory}: {}", atomos_error::said(&error))))
}

/// `element` of `factory` given `settings`, each read as GStreamer reads
/// a property from text.
fn set(
    element: &gstreamer::Element,
    factory: &str,
    settings: &[(&str, String)],
) -> Result<(), Error> {
    for (property, value) in settings {
        let refused = || Error::Setting {
            factory: factory.to_owned(),
            property: (*property).to_owned(),
            value: value.clone(),
        };
        let spec = element.find_property(property).ok_or_else(refused)?;
        let read = glib::Value::deserialize_with_pspec(value, &spec).map_err(|_| refused())?;
        element.set_property_from_value(property, &read);
    }
    Ok(())
}

/// The demuxer for `path`: Matroska's for `.mkv`, the ISO base media
/// format's for the rest (`.mp4`, `.mov`).
fn demuxer(path: &Path) -> &'static str {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("mkv" | "webm") => "matroskademux",
        _ => "qtdemux",
    }
}

/// A graph's file source and demuxer, added to `pipeline`; each video
/// pad the demuxer makes handed to `linked`, the others left alone.
fn demuxed(
    pipeline: &gstreamer::Pipeline,
    path: &Path,
    linked: impl Fn(&gstreamer::Pad, Codec) + Send + Sync + 'static,
) -> Result<(), Error> {
    let source = made("filesrc")?;
    source.set_property("location", path.to_string_lossy().as_ref());
    let demuxer = made(demuxer(path))?;
    chained(pipeline, &[source, demuxer.clone()])?;
    demuxer.connect_pad_added(move |_, pad| {
        let codec = pad
            .current_caps()
            .and_then(|caps| caps.structure(0).map(|s| s.name().to_string()))
            .and_then(|name| Codec::of(&name));
        if let Some(codec) = codec {
            linked(pad, codec);
        }
    });
    Ok(())
}

/// The elements of `factories` added to `pipeline` and linked in order;
/// each started where the graph already runs.
fn chained(pipeline: &gstreamer::Pipeline, elements: &[gstreamer::Element]) -> Result<(), Error> {
    pipeline
        .add_many(elements)
        .and_then(|()| gstreamer::Element::link_many(elements))
        .map_err(built)
}

/// The bus's next end or error within `limit`: none at the end.
fn ended(pipeline: &gstreamer::Pipeline, limit: Duration) -> Result<(), Error> {
    let message = pipeline.bus().and_then(|bus| {
        bus.timed_pop_filtered(
            gstreamer::ClockTime::from_nseconds(
                u64::try_from(limit.as_nanos()).unwrap_or(u64::MAX),
            ),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
    });
    finished(message.as_ref(), limit)
}

/// What a graph's last word says: an end, an error, or nothing within
/// `limit`.
fn finished(message: Option<&gstreamer::Message>, limit: Duration) -> Result<(), Error> {
    match message.map(|message| message.view()) {
        Some(gstreamer::MessageView::Eos(_)) => Ok(()),
        Some(gstreamer::MessageView::Error(error)) => Err(said(error)),
        _ => Err(Error::Unfinished(limit.as_secs())),
    }
}

/// Why a graph that should still run already ended: what its bus's last
/// end or error says, none where it said neither.
#[must_use]
pub fn cut(message: Option<&gstreamer::Message>) -> Option<String> {
    match message.map(|message| message.view()) {
        Some(gstreamer::MessageView::Eos(_)) => Some("its stream ended".to_owned()),
        Some(gstreamer::MessageView::Error(error)) => Some(atomos_error::said(&said(error))),
        _ => None,
    }
}

/// An error message as [`Error::Stream`].
fn said(error: &gstreamer::message::Error) -> Error {
    Error::Stream {
        element: error.src().map_or_else(
            || "the graph".to_owned(),
            |source| source.name().to_string(),
        ),
        message: format!(
            "{} ({})",
            error.error(),
            error.debug().map_or_default(|d| d.to_string())
        ),
    }
}

/// The demuxer's `pad` of `codec` counted packet by packet into
/// `packets` and parsed to a sink, its parser kept in `parser_kept`;
/// none where the graph is gone or the parser is not made.
fn parsing(
    pipeline: &glib::WeakRef<gstreamer::Pipeline>,
    pad: &gstreamer::Pad,
    codec: Codec,
    packets: &Arc<Mutex<Vec<(u64, u64)>>>,
    parser_kept: &Arc<Mutex<Option<(Codec, gstreamer::Element)>>>,
) -> Option<()> {
    let pipeline = pipeline.upgrade()?;
    let counted = Arc::clone(packets);
    pad.add_probe(gstreamer::PadProbeType::BUFFER, move |_, info| {
        // A packet without a timestamp has no place in the clip's time.
        let packet = info.buffer().and_then(|buffer| {
            Some((buffer.pts()?.nseconds(), u64::try_from(buffer.size()).ok()?))
        });
        counted
            .lock()
            .into_iter()
            .zip(packet)
            .for_each(|(mut held, packet)| held.push(packet));
        gstreamer::PadProbeReturn::Ok
    });
    let parser = made(codec.parser()).ok()?;
    let sink = made("fakesink").ok()?;
    // As fast as it parses: a sink that syncs would play the clip.
    sink.set_property("sync", false);
    sink.set_property("async", false);
    chained(&pipeline, &[parser.clone(), sink]).ok()?;
    pad.link(&parser.static_pad("sink")?).ok()?;
    pipeline.sync_children_states().ok()?;
    *parser_kept.lock().ok()? = Some((codec, parser));
    Some(())
}

/// A file's facts: its demuxer and its parser alone, every packet counted.
///
/// # Errors
///
/// [`Error`] where the graph fails or the file holds no video it reads.
pub fn facts(path: &Path, limit: Duration) -> Result<Facts, Error> {
    let pipeline = gstreamer::Pipeline::new();
    let packets = Arc::new(Mutex::new(Vec::new()));
    let parsed: Arc<Mutex<Option<(Codec, gstreamer::Element)>>> = Arc::new(Mutex::new(None));
    let weak = pipeline.downgrade();
    let (counted, parser_kept) = (Arc::clone(&packets), Arc::clone(&parsed));
    demuxed(&pipeline, path, move |pad, codec| {
        let _ = parsing(&weak, pad, codec, &counted, &parser_kept);
    })?;
    let result = run(&pipeline, limit);
    let found = parsed
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
        .and_then(|(codec, parser)| {
            parser
                .static_pad("src")
                .and_then(|pad| pad.current_caps())
                .map(|caps| (codec, caps))
        });
    let _ = changed(&pipeline, gstreamer::State::Null);
    result?;
    let packets = packets.lock().map_or_default(|p| p.clone());
    let (codec, structure) = found
        .and_then(|(codec, caps)| Some((codec, caps.structure(0)?.to_owned())))
        .ok_or(Error::Unread(path.display().to_string()))?;
    let integer = |name: &str| structure.get::<i32>(name).ok();
    let rate = structure
        .get::<gstreamer::Fraction>("framerate")
        .map_or((0, 1), |f| (f.numer(), f.denom()));
    let start = packets.iter().map(|(at, _)| *at).min().unwrap_or(0);
    let last = packets.iter().map(|(at, _)| *at).max().unwrap_or(0);
    let frame = u64::try_from(rate.1)
        .ok()
        .zip(u64::try_from(rate.0).ok())
        .and_then(|(denominator, numerator)| (1_000_000_000 * denominator).checked_div(numerator))
        .unwrap_or(0);
    Ok(Facts {
        codec,
        width: u32::try_from(integer("width").unwrap_or(0)).unwrap_or(0),
        height: u32::try_from(integer("height").unwrap_or(0)).unwrap_or(0),
        rate,
        // The parsers say it as an unsigned integer; 8 where they do not.
        depth: structure.get::<u32>("bit-depth-luma").unwrap_or(8),
        colorimetry: structure.get::<String>("colorimetry").ok(),
        start,
        duration: last - start + frame,
        packets,
    })
}

/// A `capsfilter` that lets `caps` alone pass.
fn filtered(caps: &str) -> Result<gstreamer::Element, Error> {
    let filter = made("capsfilter")?;
    filter.set_property("caps", gstreamer::Caps::from_str(caps).map_err(built)?);
    Ok(filter)
}

/// `pipeline` played to its end within `limit`.
fn run(pipeline: &gstreamer::Pipeline, limit: Duration) -> Result<(), Error> {
    changed(pipeline, gstreamer::State::Playing).map_err(built)?;
    ended(pipeline, limit)
}

/// The decoder, converter and encoder of `job`, made and set, with the
/// filter between converter and encoder.
fn stages(job: &Job<'_>) -> Result<Vec<gstreamer::Element>, Error> {
    let codec = job.facts.codec;
    let mut elements = vec![
        made(codec.parser())?,
        made(&found(job.worker.decoders[codec.index()])?)?,
    ];
    if job.encoder.is_none() && job.size.is_none() && job.converter.is_empty() {
        return Ok(elements);
    }
    let converter = made(job.worker.converter)?;
    set(&converter, job.worker.converter, &job.converter)?;
    let caps = match job.size {
        Some((width, height)) => format!("{},width={width},height={height}", job.worker.frames),
        None => job.worker.frames.to_owned(),
    };
    elements.extend([converter, filtered(&caps)?]);
    if let Some(encoding) = &job.encoder {
        let encoder = made(&encoding.factory)?;
        set(&encoder, &encoding.factory, &encoding.settings)?;
        elements.push(encoder);
    }
    Ok(elements)
}

/// A graph started: its pipeline, what it counts, and when it began.
#[derive(Debug)]
pub struct Running {
    /// The pipeline.
    pipeline: gstreamer::Pipeline,
    /// The bytes counted, and the frames out.
    bytes: Arc<AtomicU64>,
    /// Frames out.
    frames: Arc<AtomicU64>,
    /// The element whose input caps the run reports.
    reported: gstreamer::Element,
    /// Told once the first frame came out.
    first: mpsc::Receiver<()>,
    /// When it began.
    began: Instant,
    /// The processor time then, where it was read.
    processor: Option<u64>,
    /// The package's energy counter then, or why it was not read.
    energy: Result<Reading, machine::Error>,
}

/// What the evidence says where the program's processor time was not
/// read.
pub const PROCESSOR_TIME_UNREAD: &str = "the program's processor time was not read";

/// What the evidence says where the package's counter went back by more
/// than its range.
pub const ENERGY_UNCOUNTED: &str =
    "the package's energy counter read as no use: it went back by more than its range";

/// The program's processor time, in nanoseconds, where its clock reads.
fn processor_time() -> Option<u64> {
    let pid = atomos_syscall_process::process::Pid::from_raw(
        i32::try_from(std::process::id()).unwrap_or(0),
    );
    pid.and_then(|pid| {
        atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::ProcessCpuTime(pid)).ok()
    })
    .map(|time| {
        u64::try_from(time.tv_sec).unwrap_or(0) * 1_000_000_000
            + u64::try_from(time.tv_nsec).unwrap_or(0)
    })
}

/// The package's energy counter now, `began` the clock's origin.
fn reading(machine: &Machine, began: Instant) -> Result<Reading, machine::Error> {
    Reading::of(
        machine,
        i64::try_from(began.elapsed().as_nanos()).unwrap_or(i64::MAX),
    )
}

/// The processor time and the energy between the readings `before` and
/// `after`, and a sentence for each that could not be measured.
#[must_use]
pub fn spent(
    processor: [Option<u64>; 2],
    energy: [Result<Reading, machine::Error>; 2],
) -> (Option<u64>, Option<u64>, Vec<String>) {
    let mut missing = Vec::new();
    let [processor_before, processor_after] = processor;
    let processor = processor_before
        .zip(processor_after)
        .map(|(before, after)| after.saturating_sub(before));
    missing.extend(
        processor
            .is_none()
            .then_some(PROCESSOR_TIME_UNREAD.to_owned()),
    );
    let [energy_before, energy_after] = energy;
    let energy = energy_before
        .and_then(|before| energy_after.map(|after| (before, after)))
        .map_err(|error| {
            format!(
                "the package's energy was not read: {}",
                atomos_error::said(&error)
            )
        })
        .and_then(|(before, after)| consumed(&before, &after).ok_or(ENERGY_UNCOUNTED.to_owned()));
    let energy = match energy {
        Ok(used) => Some(used),
        Err(why) => {
            missing.push(why);
            None
        }
    };
    (processor, energy, missing)
}

/// What leaves `element` counted: the bytes and frames presented inside
/// `window` (all where none), and a word at the first. A frame's time is
/// its stream time by the pad's segment, never its raw timestamp:
/// `x264enc`, `x265enc` and the VA encoders shift their timestamps by an
/// offset their segment carries (`GstVideoEncoder`'s minimum PTS). A
/// window's seek reaches no counted pad: the encoder's gate holds it back.
fn counting(
    pad: &gstreamer::Pad,
    window: Option<(u64, u64)>,
) -> (Arc<AtomicU64>, Arc<AtomicU64>, mpsc::Receiver<()>) {
    let bytes = Arc::new(AtomicU64::new(0));
    let frames = Arc::new(AtomicU64::new(0));
    let (out, first_frame) = mpsc::sync_channel(1);
    let (byte_count, frame_count) = (Arc::clone(&bytes), Arc::clone(&frames));
    pad.add_probe(gstreamer::PadProbeType::BUFFER, move |pad, info| {
        if let Some(buffer) = info.buffer()
            && window.is_none_or(|(from, to)| {
                stream_time(pad, buffer).is_some_and(|at| (from..to).contains(&at))
            })
        {
            byte_count.fetch_add(u64::try_from(buffer.size()).unwrap_or(0), Ordering::Relaxed);
            frame_count.fetch_add(1, Ordering::Relaxed);
            // Full after the first: the later frames tell no one.
            let _ = out.try_send(());
        }
        gstreamer::PadProbeReturn::Ok
    });
    (bytes, frames, first_frame)
}

/// `buffer`'s presentation as stream time, in nanoseconds, by `pad`'s
/// segment; none without a timestamp or a time segment.
fn stream_time(pad: &gstreamer::Pad, buffer: &gstreamer::BufferRef) -> Option<u64> {
    let pts = buffer.pts()?;
    let event = pad.sticky_event::<gstreamer::event::Segment>(0)?;
    let segment = event.segment().downcast_ref::<gstreamer::ClockTime>()?;
    segment
        .to_stream_time(pts)
        .map(gstreamer::ClockTime::nseconds)
}

/// For a window's encoder, two probes on the pad before it: one that
/// holds back its data and serialized events until the window's seek is
/// done, and one that drops the seek's flush -- GStreamer calls a blocking
/// probe for no flush, which is no serialized event. The encoder's first
/// event is then the window's own stream: some encoders crash on a flush
/// before their first caps (svtav1enc of GStreamer 1.26 asks its library,
/// not yet made, for a packet).
fn gated(
    job: &Job<'_>,
    elements: &[gstreamer::Element],
) -> Option<(gstreamer::Pad, [gstreamer::PadProbeId; 2])> {
    job.encoder.as_ref()?;
    job.window?;
    let pad = elements
        .len()
        .checked_sub(2)
        .and_then(|before| elements.get(before))?
        .static_pad("src")?;
    let held = pad.add_probe(gstreamer::PadProbeType::BLOCK_DOWNSTREAM, |_, _| {
        gstreamer::PadProbeReturn::Ok
    })?;
    // Neither is an idle probe, so GStreamer adds each (it gives none back
    // only where an idle probe ran and removed itself at once).
    let dropped = pad.add_probe(gstreamer::PadProbeType::EVENT_FLUSH, |_, _| {
        gstreamer::PadProbeReturn::Drop
    })?;
    Some((pad, [held, dropped]))
}

/// `job` built and started on `machine`: whole, or warmed and seeked to
/// its window once the demuxer's pad is linked.
///
/// # Errors
///
/// [`Error`] where the graph is not built or does not start.
pub fn start(machine: &Machine, job: &Job<'_>, limit: Duration) -> Result<Running, Error> {
    let pipeline = gstreamer::Pipeline::new();
    let mut elements = stages(job)?;
    let reported = elements.last().cloned().ok_or(Error::Empty)?;
    let gate = gated(job, &elements);
    let counted = match &job.encoder {
        Some(encoding) => {
            elements.push(made(encoding.codec.parser())?);
            let parser = elements.last().cloned();
            elements.push(filtered(encoding.codec.stream())?);
            parser
        }
        None => None,
    };
    if let Some(output) = job.output {
        let muxer = made("matroskamux")?;
        let file = made("filesink")?;
        file.set_property("location", output.to_string_lossy().as_ref());
        elements.extend([muxer, file]);
    } else {
        let sink = made("fakesink")?;
        sink.set_property("sync", false);
        sink.set_property("async", false);
        elements.push(sink);
    }
    chained(&pipeline, &elements)?;
    let probed = counted.unwrap_or_else(|| reported.clone());
    let window = job
        .window
        .map(|w| (job.facts.start + w.start, job.facts.start + w.end));
    let counted = probed.static_pad("src").ok_or(Error::Empty)?;
    let (bytes, frames, first_frame) = counting(&counted, window);
    let first = elements.first().cloned().ok_or(Error::Empty)?;
    let (linked, link_seen) = mpsc::channel();
    let link_sender = Mutex::new(linked);
    demuxed(&pipeline, job.path, move |pad, _| {
        // The first video pad alone is linked, and told.
        let _ = first
            .static_pad("sink")
            .filter(|input| !input.is_linked() && pad.link(input).is_ok())
            .and_then(|_| link_sender.lock().ok())
            .map(|sender| sender.send(()));
    })?;
    let began = Instant::now();
    let processor = processor_time();
    let energy = reading(machine, began);
    if let Err(error) = played(&pipeline, job, &link_seen, gate, limit) {
        // A graph that did not start is stopped, its elements closed under
        // the lock, never left paused with its threads running.
        let _ = changed(&pipeline, gstreamer::State::Null);
        return Err(error);
    }
    Ok(Running {
        pipeline,
        bytes,
        frames,
        reported,
        first: first_frame,
        began,
        processor,
        energy,
    })
}

/// `pipeline` of `job` played: first warmed and seeked to its window, where
/// it has one, once the demuxer's pad is `linked`, its `gate` then lifted.
///
/// # Errors
///
/// [`Error`] where a change of state or the seek is refused, or the pad is
/// not linked within `limit`.
fn played(
    pipeline: &gstreamer::Pipeline,
    job: &Job<'_>,
    linked: &mpsc::Receiver<()>,
    gate: Option<(gstreamer::Pad, [gstreamer::PadProbeId; 2])>,
    limit: Duration,
) -> Result<(), Error> {
    if let Some(window) = job.window {
        changed(pipeline, gstreamer::State::Paused).map_err(built)?;
        linked
            .recv_timeout(limit)
            .map_err(|_| Error::Unfinished(limit.as_secs()))?;
        let _ = pipeline.state(gstreamer::ClockTime::from_seconds(limit.as_secs()));
        pipeline
            .seek(
                1.0,
                gstreamer::SeekFlags::FLUSH | gstreamer::SeekFlags::ACCURATE,
                gstreamer::SeekType::Set,
                gstreamer::ClockTime::from_nseconds(job.facts.start + window.from),
                gstreamer::SeekType::Set,
                gstreamer::ClockTime::from_nseconds(job.facts.start + window.end),
            )
            .map_err(built)?;
    }
    if let Some((pad, probes)) = gate {
        for probe in probes {
            pad.remove_probe(probe);
        }
    }
    changed(pipeline, gstreamer::State::Playing).map_err(built)?;
    Ok(())
}

impl Running {
    /// Whether the graph's first frame came out within `limit`.
    #[must_use]
    pub fn producing(&self, limit: Duration) -> bool {
        self.first.recv_timeout(limit).is_ok()
    }

    /// The graph waited for to its end within `limit`, then measured.
    ///
    /// # Errors
    ///
    /// [`Error`] where it fails or does not end.
    pub fn ended(self, machine: &Machine, limit: Duration) -> Result<Measured, Error> {
        let result = ended(&self.pipeline, limit);
        let measured = self.stopped(machine);
        result.map(|()| measured)
    }

    /// Why the graph already ended, where it did: its end or its error,
    /// none while it still runs.
    #[must_use]
    pub fn cut_short(&self) -> Option<String> {
        let message = self.pipeline.bus().and_then(|bus| {
            bus.pop_filtered(&[gstreamer::MessageType::Eos, gstreamer::MessageType::Error])
        });
        cut(message.as_ref())
    }

    /// The graph stopped where it is, and measured.
    #[must_use]
    pub fn stopped(self, machine: &Machine) -> Measured {
        let wall = u64::try_from(self.began.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let (processor, energy, missing) = spent(
            [self.processor, processor_time()],
            [self.energy, reading(machine, self.began)],
        );
        let caps = self
            .reported
            .static_pad("sink")
            .and_then(|pad| pad.current_caps())
            .map_or_default(|caps| caps.to_string());
        let _ = changed(&self.pipeline, gstreamer::State::Null);
        Measured {
            bytes: self.bytes.load(Ordering::Relaxed),
            frames: self.frames.load(Ordering::Relaxed),
            wall,
            processor,
            energy,
            missing,
            caps,
        }
    }
}

/// The microjoules the package used from `before` to `after`, its counter
/// wrapped once at most; none where the two do not read as a use.
#[must_use]
pub fn consumed(before: &Reading, after: &Reading) -> Option<u64> {
    let used = after.microjoules - before.microjoules;
    u64::try_from(if used < 0 { used + after.range } else { used }).ok()
}

/// `job` run to its end within `limit` and measured.
///
/// # Errors
///
/// [`Error`] where the graph fails or does not end.
pub fn measured(machine: &Machine, job: &Job<'_>, limit: Duration) -> Result<Measured, Error> {
    start(machine, job, limit)?.ended(machine, limit)
}

/// One decoding branch of a judgement: `path` decoded by `processor` and
/// converted to 8-bit 4:2:0 of `size`, into an application sink.
fn branch(
    pipeline: &gstreamer::Pipeline,
    processor: &Worker,
    path: &Path,
    codec: Codec,
    size: (u32, u32),
) -> Result<gstreamer::Element, Error> {
    let sink = made("appsink")?;
    sink.set_property("sync", false);
    sink.set_property("max-buffers", 4_u32);
    let filter = made("capsfilter")?;
    let caps = gstreamer::Caps::from_str(&format!(
        "video/x-raw,format=I420,width={},height={}",
        size.0, size.1
    ))
    .map_err(built)?;
    filter.set_property("caps", &caps);
    let elements = [
        made(codec.parser())?,
        made(&found(processor.decoders[codec.index()])?)?,
        made("videoconvertscale")?,
        filter,
        sink.clone(),
    ];
    chained(pipeline, &elements)?;
    let first = elements[0].clone();
    demuxed(pipeline, path, move |pad, _| {
        // The first video pad alone is linked.
        let _ = first
            .static_pad("sink")
            .filter(|input| !input.is_linked())
            .map(|input| pad.link(&input));
    })?;
    Ok(sink)
}

/// The next frame of `sink` as a picture; none at its end.
fn pulled(
    sink: &gstreamer::Element,
    pipeline: &gstreamer::Pipeline,
    frame_wait: Duration,
) -> Result<Option<Picture>, Error> {
    let wait = u64::try_from(frame_wait.as_nanos()).unwrap_or(u64::MAX);
    let sample = sink.emit_by_name::<Option<gstreamer::Sample>>("try-pull-sample", &[&wait]);
    let Some(sample) = sample else {
        if sink.property::<bool>("eos") {
            return Ok(None);
        }
        let said = pipeline.bus().and_then(|bus| {
            bus.pop_filtered(&[gstreamer::MessageType::Eos, gstreamer::MessageType::Error])
        });
        return finished(said.as_ref(), frame_wait).map(|()| None);
    };
    let caps = sample.caps().ok_or(Error::Frame)?;
    let info = gstreamer_video::VideoInfo::from_caps(caps).or(Err(Error::Frame))?;
    let buffer = sample.buffer().ok_or(Error::Frame)?;
    let frame = gstreamer_video::VideoFrameRef::from_buffer_ref_readable(buffer, &info)
        .or(Err(Error::Frame))?;
    let planes: Result<Vec<Vec<i16>>, Error> = (0..3)
        .map(|plane| {
            let data = frame.plane_data(plane).or(Err(Error::Frame))?;
            let index = usize::try_from(plane).or(Err(Error::Frame))?;
            let stride = frame
                .plane_stride()
                .get(index)
                .and_then(|stride| usize::try_from(*stride).ok())
                .ok_or(Error::Frame)?;
            let component = u8::try_from(plane).or(Err(Error::Frame))?;
            let width = usize::try_from(info.comp_width(component)).or(Err(Error::Frame))?;
            let height = usize::try_from(info.comp_height(component)).or(Err(Error::Frame))?;
            let mut samples = Vec::with_capacity(width.saturating_mul(height));
            for row in 0..height {
                let start = row.saturating_mul(stride);
                let line = data
                    .get(start..start.saturating_add(width))
                    .ok_or(Error::Frame)?;
                samples.extend(line.iter().map(|&sample| i16::from(sample)));
            }
            Ok(samples)
        })
        .collect();
    let mut planes = planes?.into_iter();
    Ok(Some(Picture {
        planes: [
            planes.next().unwrap_or_default(),
            planes.next().unwrap_or_default(),
            planes.next().unwrap_or_default(),
        ],
    }))
}

/// XPSNR of `encoded` (Matroska, of `codec`) against its source at
/// `path`, both decoded by `processor`'s elements to 8-bit 4:2:0 of `size`, frame
/// for frame: each component's total, and the frames compared.
///
/// # Errors
///
/// [`Error`] where a graph fails or the two do not pair frame for frame.
pub fn judged(
    processor: &Worker,
    path: &Path,
    facts: &Facts,
    encoded: &Path,
    codec: Codec,
    size: (u32, u32),
    frame_wait: Duration,
) -> Result<([f64; 3], u64), Error> {
    let pipeline = gstreamer::Pipeline::new();
    let original = branch(&pipeline, processor, path, facts.codec, size)?;
    let distorted = branch(&pipeline, processor, encoded, codec, size)?;
    let mut measure = Xpsnr::new(Format {
        width: usize::try_from(size.0).unwrap_or(0),
        height: usize::try_from(size.1).unwrap_or(0),
        depth: 8,
        frame_rate: facts.whole_rate(),
    })?;
    changed(&pipeline, gstreamer::State::Playing).map_err(built)?;
    let outcome = paired([&original, &distorted], &pipeline, &mut measure, frame_wait);
    let _ = changed(&pipeline, gstreamer::State::Null);
    let frames = outcome?;
    let total = measure.total().ok_or(NO_FRAMES)?;
    Ok((total, frames))
}

/// The frames of the two `sinks` -- the source's, the encoded's -- added
/// to `measure` pair by pair to their end: how many.
fn paired(
    [original, distorted]: [&gstreamer::Element; 2],
    pipeline: &gstreamer::Pipeline,
    measure: &mut Xpsnr,
    frame_wait: Duration,
) -> Result<u64, Error> {
    let mut frames = 0;
    loop {
        let source = pulled(original, pipeline, frame_wait)?;
        let encoded = pulled(distorted, pipeline, frame_wait)?;
        match (source, encoded) {
            (Some(source), Some(encoded)) => {
                measure.add(&source, &encoded)?;
                frames += 1;
            }
            (None, None) => return Ok(frames),
            (source, encoded) => {
                return Err(Error::Unpaired {
                    source_frames: frames + u64::from(source.is_some()),
                    encoded: frames + u64::from(encoded.is_some()),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use gstreamer::prelude::*;

    use super::{CHANGING, changed, started};

    /// Verifies: REQ-CI-6085. Technique: state-transition. Oracle: invariant.
    /// A graph changes its state under the process's lock: each change its
    /// elements and the graph post on the changing thread is posted while
    /// the lock is held (the oracle: `try_lock` is refused a lock that is
    /// held, by this thread too).
    #[test]
    fn a_graph_changes_its_state_under_the_process_s_lock() {
        started().expect("GStreamer");
        let pipeline = gstreamer::Pipeline::with_name("held");
        let sink = gstreamer::ElementFactory::make("fakesink")
            .name("sink")
            .build()
            .expect("made");
        pipeline.add(&sink).expect("added");
        let seen: Arc<Mutex<Vec<(String, gstreamer::State, bool)>>> = Arc::default();
        let noted = Arc::clone(&seen);
        pipeline
            .bus()
            .expect("a bus")
            .set_sync_handler(move |_, message| {
                if let gstreamer::MessageView::StateChanged(change) = message.view() {
                    let source = message.src().map(|source| source.name().to_string());
                    noted.lock().unwrap_or_else(PoisonError::into_inner).push((
                        source.unwrap_or_default(),
                        change.current(),
                        CHANGING.try_lock().is_err(),
                    ));
                }
                gstreamer::BusSyncReply::Drop
            });
        assert_eq!(
            changed(&pipeline, gstreamer::State::Ready),
            Ok(gstreamer::StateChangeSuccess::Success)
        );
        assert_eq!(
            changed(&pipeline, gstreamer::State::Null),
            Ok(gstreamer::StateChangeSuccess::Success)
        );
        let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
        for name in ["held", "sink"] {
            assert!(
                seen.contains(&(name.to_owned(), gstreamer::State::Ready, true)),
                "{name}: {seen:?}"
            );
        }
        assert!(seen.iter().all(|(_, _, held)| *held), "{seen:?}");
    }
}
