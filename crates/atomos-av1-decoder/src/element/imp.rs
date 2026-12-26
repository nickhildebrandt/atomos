// SPDX-License-Identifier: Apache-2.0
//
// From gst-plugin-dav1d 0.15.4 (gst-plugins-rs), Copyright (C) 2019
// Philippe Normand and the gst-plugins-rs contributors, under MIT OR
// Apache-2.0, taken under Apache-2.0; the notices are in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0272 records:
// `src/dav1ddec/imp.rs` without its picture allocator and its buffer pool,
// its four properties and its estimate of dav1d's threads, a picture
// handed on in dav1d's own memory as the element of gst-plugin-dav1d
// 0.13 handed it on; dav1d's settings fixed to AV1's pictures; the
// locking restructured, since nothing calls back into the element while
// dav1d decodes.

//! The element's implementation: `GStreamer`'s video decoder over dav1d.
//!
//! A frame's data is handed to dav1d with the frame's number; each picture
//! dav1d hands back is matched to its frame by that number, the output's
//! format set where the picture's differs from it, and the picture handed
//! on with the fewest copies the graph allows, by one rule decided at each
//! allocation query. Where downstream offers a pool of its own, the planes
//! are written straight into a buffer of it ([`crate::picture`]): that
//! write is the upload -- `glupload`'s pool, say, is the graphics card's
//! buffers mapped, where a picture lent instead is copied into them by
//! `glupload` all the same, and dearer (measurement 0236, section 6).
//! Where downstream offers none and reads a video meta, the picture is
//! lent in dav1d's own memory: a buffer of one read-only memory a plane,
//! which holds dav1d's picture by its reference count until the last
//! holder downstream lets it go, and a video meta that says each plane's
//! offset and stride; dav1d's pool grows by what is held, so a picture
//! held downstream never stalls it. Where it offers neither, the planes
//! are written into a buffer of the decoder's own pool. Each picture
//! written is counted (`copied`), each lent one while it is held
//! (`held`). dav1d is held under one lock, never while a frame goes
//! downstream: a flush or a stop that comes meanwhile waits for no
//! picture.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use dav1d::{PixelLayout, PlanarImageComponent};
use gstreamer as gst;
use gstreamer::glib;
use gstreamer::prelude::*;
use gstreamer::subclass::prelude::*;
use gstreamer_video as video;
use gstreamer_video::prelude::*;
use gstreamer_video::subclass::prelude::*;

use crate::picture::{self, Coded, Rows};

/// The debug category of the element's lines in `GStreamer`'s log.
static CATEGORY: LazyLock<gst::DebugCategory> = LazyLock::new(|| {
    gst::DebugCategory::new(
        crate::SOFTWARE,
        gst::DebugColorFlags::empty(),
        Some("atomos's AV1 decoder, dav1d"),
    )
});

/// What the element holds from a stream's format to its stop.
#[derive(Debug)]
struct State {
    /// dav1d, for this format.
    decoder: dav1d::Decoder,
    /// The stream as its caps describe it.
    input: video::VideoCodecState<'static, video::video_codec_state::Readable>,
    /// Whether the output's format has been set since this format came:
    /// new caps of the same pictures -- another frame rate or aspect
    /// ratio -- set it anew.
    negotiated: bool,
    /// The number of the frame last handed to dav1d, whose data it may
    /// hold back ([`Av1Decoder::settled`]).
    sent: i64,
    /// Monochrome's chroma of no colour, made once for every picture of
    /// the same depth and size ([`Av1Decoder::neutral`]).
    neutral: Option<(Neutral, gst::Memory)>,
}

/// What a plane of neutral chroma is made for: a sample's bits, a row's
/// bytes and the rows.
type Neutral = (usize, usize, usize);

/// What the element counts of the pictures it hands on, its read-only
/// properties `held` and `copied`.
#[derive(Debug, Default)]
struct Counts {
    /// dav1d's pictures a buffer downstream holds now.
    held: AtomicU64,
    /// The pictures written into a buffer of a pool, not lent.
    copied: AtomicU64,
}

/// A picture of dav1d's lent downstream, counted held until the last
/// memory of its planes is freed.
#[derive(Debug)]
struct Lent(Arc<Counts>);

impl Lent {
    /// A picture lent now, counted in `counts`.
    fn new(counts: &Arc<Counts>) -> Arc<Self> {
        counts.held.fetch_add(1, Ordering::Relaxed);
        Arc::new(Self(Arc::clone(counts)))
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        self.0.held.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One plane of a lent picture, the bytes of a memory of `GStreamer`'s:
/// dav1d's picture, held by its reference count, read where it is.
#[derive(Debug)]
struct LentPlane {
    /// The plane, which holds its picture.
    plane: dav1d::Plane,
    /// The picture it is counted with.
    _lent: Arc<Lent>,
}

impl AsRef<[u8]> for LentPlane {
    fn as_ref(&self) -> &[u8] {
        &self.plane
    }
}

/// The element.
#[derive(Debug, Default)]
pub struct Av1Decoder {
    /// dav1d and the stream, while there is a format.
    state: Mutex<Option<State>>,
    /// Whether a picture is lent, not written into a buffer of
    /// downstream's or the decoder's pool: downstream reads a video meta
    /// and offers no pool of its own, as it answered the last allocation
    /// query.
    lending: AtomicBool,
    /// The pictures held downstream and copied.
    counts: Arc<Counts>,
}

/// dav1d's planes, in a picture's order.
const COMPONENTS: [PlanarImageComponent; 3] = [
    PlanarImageComponent::Y,
    PlanarImageComponent::U,
    PlanarImageComponent::V,
];

/// dav1d's settings: every in-loop filter and film grain, which make
/// AV1's pictures; the highest spatial layer of a temporal unit alone, as
/// AV1's reference decoder hands it on; a thread a core; one frame
/// decoded at a time ([`picture::FRAME_DELAY`]); and no picture of more
/// samples than AV1's largest level allows ([`picture::FRAME_SIZE_LIMIT`]),
/// where dav1d's own default is no bound.
fn settings() -> dav1d::Settings {
    let mut settings = dav1d::Settings::new();
    settings.set_n_threads(0);
    settings.set_max_frame_delay(picture::FRAME_DELAY);
    settings.set_frame_size_limit(picture::FRAME_SIZE_LIMIT);
    settings.set_apply_grain(true);
    settings.set_inloop_filters(dav1d::InloopFilterType::all());
    settings.set_all_layers(false);
    settings
}

/// What a picture is coded in, from its sequence header: a code point AV1
/// reserves read as unspecified ([`crate::picture`]).
fn coded(decoded: &dav1d::Picture) -> Coded {
    Coded {
        range: decoded.color_range(),
        matrix: decoded.matrix_coefficients(),
        transfer: decoded.transfer_characteristic(),
        primaries: decoded.color_primaries(),
        location: decoded.chroma_location(),
    }
}

impl Av1Decoder {
    /// The state, whatever thread held it last: a thread that panicked
    /// holding it left nothing half-changed that a picture relies on.
    fn locked(&self) -> MutexGuard<'_, Option<State>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands a frame's `data` to dav1d, numbered `number`: `true` where
    /// dav1d took it all, `false` where it holds some back for after its
    /// next pictures ([`Self::settled`]). Data dav1d refuses is an error
    /// of the stream's, counted against `max-errors`, and its frame let go.
    fn send(
        &self,
        data: gst::MappedBuffer<gst::buffer::Readable>,
        number: i64,
    ) -> Result<bool, gst::FlowError> {
        let mut locked = self.locked();
        let state = locked.as_mut().ok_or(gst::FlowError::Flushing)?;
        state.sent = number;
        let sent = state.decoder.send_data(data, Some(number), None, None);
        drop(locked);
        self.sent(sent, number)
    }

    /// Hands dav1d what it held back of the frame last sent, as
    /// [`Self::send`]; `true` where it holds nothing back.
    fn send_pending(&self) -> Result<bool, gst::FlowError> {
        let mut locked = self.locked();
        let state = locked.as_mut().ok_or(gst::FlowError::Flushing)?;
        let (sent, number) = (state.decoder.send_pending_data(), state.sent);
        drop(locked);
        self.sent(sent, number)
    }

    /// Hands on pictures until dav1d has taken all it held back, where it
    /// had `taken` all already or not. dav1d takes no new data while it
    /// holds some back, so a frame whose pictures could not be handed on --
    /// refused downstream -- leaves the next frame to settle first.
    fn settled(&self, mut taken: bool) -> Result<(), gst::FlowError> {
        while !taken {
            self.forward(false)?;
            taken = self.send_pending()?;
        }
        Ok(())
    }

    /// What dav1d answered to frame `number`'s data, judged: a refusal lets
    /// the frame go, as no picture of it will come.
    fn sent(&self, sent: Result<(), dav1d::Error>, number: i64) -> Result<bool, gst::FlowError> {
        let element = self.obj();
        sent.as_ref()
            .err()
            .filter(|error| !error.is_again())
            .and_then(|_| i32::try_from(number).ok())
            .and_then(|number| element.frame(number))
            .into_iter()
            .for_each(|frame| element.release_frame(frame));
        self.judged(sent.map(|()| true))
    }

    /// The next picture dav1d has ready, if any.
    fn picture(&self) -> Result<Option<dav1d::Picture>, gst::FlowError> {
        let taken = match self.locked().as_mut() {
            Some(state) => state.decoder.get_picture(),
            None => return Ok(None),
        };
        self.judged(taken.map(Some))
    }

    /// What dav1d answered: its value, `false` or `None` where it asks to
    /// be asked again, and an error of the stream's for anything else --
    /// one of `max-errors`, after which the stream goes on.
    fn judged<T: Default>(&self, answer: Result<T, dav1d::Error>) -> Result<T, gst::FlowError> {
        match answer {
            Ok(value) => Ok(value),
            Err(error) if error.is_again() => Ok(T::default()),
            Err(error) => {
                gstreamer_video::video_decoder_error!(
                    &*self.obj(),
                    1,
                    gst::StreamError::Decode,
                    ["dav1d: {error}"]
                )?;
                Ok(T::default())
            }
        }
    }

    /// Hands on the pictures dav1d has ready: one, or, where the stream
    /// is `drain`ed, every one -- dav1d hands its last on only when asked
    /// again after it said it had none.
    fn forward(&self, drain: bool) -> Result<(), gst::FlowError> {
        let mut again = drain;
        loop {
            let Some(decoded) = self.picture()? else {
                if std::mem::take(&mut again) {
                    continue;
                }
                return Ok(());
            };
            self.hand_on(&decoded)?;
            if !drain {
                return Ok(());
            }
            again = false;
        }
    }

    /// Hands `decoded` on as its frame's output, the output's format set
    /// first where the picture's differs from it.
    fn hand_on(&self, decoded: &dav1d::Picture) -> Result<(), gst::FlowError> {
        let layout = self.negotiated(decoded)?;
        let element = self.obj();
        let number = i32::try_from(decoded.offset()).map_err(|_| gst::FlowError::Error)?;
        // A frame the decoder already let go of -- dropped by an error --
        // has no output left to fill.
        element
            .frame(number)
            .map_or(Ok(()), |frame| self.filled(frame, decoded, layout))
    }

    /// `frame`'s output, `decoded` lent in its own memory -- or, where
    /// downstream offers a pool of its own or reads no video meta, written
    /// into a buffer of a pool -- handed on.
    fn filled(
        &self,
        mut frame: video::VideoCodecFrame<'_>,
        decoded: &dav1d::Picture,
        layout: PixelLayout,
    ) -> Result<(), gst::FlowError> {
        let element = self.obj();
        let output = element
            .output_state()
            .ok_or(gst::FlowError::NotNegotiated)?;
        if self.lending.load(Ordering::Relaxed) {
            frame.set_output_buffer(self.lent(decoded, output.info())?);
        } else {
            element.allocate_output_frame(&mut frame, None)?;
            let buffer = frame.output_buffer_mut().ok_or(gst::FlowError::Error)?;
            let mut target = video::VideoFrameRef::from_buffer_ref_writable(buffer, output.info())
                .ok()
                .ok_or(gst::FlowError::Error)?;
            copied(decoded, layout, &mut target);
            self.counts.copied.fetch_add(1, Ordering::Relaxed);
        }
        element.finish_frame(frame)?;
        Ok(())
    }

    /// `decoded` as a buffer of `info`'s format in dav1d's own memory: a
    /// read-only memory for each plane, which holds the picture until it
    /// is freed, and a video meta saying where each plane is and its
    /// stride. Monochrome's chroma is one neutral plane, twice.
    fn lent(
        &self,
        decoded: &dav1d::Picture,
        info: &video::VideoInfo,
    ) -> Result<gst::Buffer, gst::FlowError> {
        let monochrome = decoded.pixel_layout() == PixelLayout::I400;
        let neutral = monochrome.then(|| self.neutral(decoded)).transpose()?;
        let counted = Lent::new(&self.counts);
        let in_place = |component| {
            let plane = decoded.plane(component);
            let stride = i32::try_from(decoded.stride(component)).unwrap_or(0);
            let held = Arc::clone(&counted);
            (
                gst::Memory::from_slice(LentPlane { plane, _lent: held }),
                stride,
            )
        };
        let mut buffer = gst::Buffer::new();
        let target = buffer.make_mut();
        let (mut offsets, mut strides, mut offset) = ([0; 3], [0; 3], 0);
        for (index, component) in COMPONENTS.into_iter().enumerate() {
            let chroma = neutral.as_ref().filter(|_| index > 0).cloned();
            let (memory, stride) = chroma.unwrap_or_else(|| in_place(component));
            offsets[index] = offset;
            strides[index] = stride;
            offset += memory.size();
            target.append_memory(memory);
        }
        let (format, width, height) = (info.format(), info.width(), info.height());
        let flags = video::VideoFrameFlags::empty();
        let described =
            video::VideoMeta::add_full(target, flags, format, width, height, &offsets, &strides);
        described.ok().ok_or(gst::FlowError::Error)?;
        Ok(buffer)
    }

    /// Monochrome `decoded`'s chroma as 4:2:0 carries it, of no colour,
    /// and its stride: one memory for every picture of the same depth and
    /// size, read-only, shared by every buffer that carries it.
    fn neutral(&self, decoded: &dav1d::Picture) -> Result<(gst::Memory, i32), gst::FlowError> {
        let bits = decoded.bits_per_component().map_or(8, |bits| bits.0);
        let wide = bits > 8;
        let (width, height) = (decoded.width(), decoded.height());
        let (samples, rows) = picture::plane(PixelLayout::I420, width, height, 1);
        let stride = samples * if wide { 2 } else { 1 };
        let said = i32::try_from(stride).ok().ok_or(gst::FlowError::Error)?;
        let made = (bits, stride, rows);
        let mut locked = self.locked();
        let state = locked.as_mut().ok_or(gst::FlowError::Flushing)?;
        let kept = state.neutral.as_ref().filter(|(kept, _)| *kept == made);
        if let Some((_, memory)) = kept {
            return Ok((memory.clone(), said));
        }
        let mut bytes = vec![0; stride * rows];
        let mut to = Rows {
            bytes: &mut bytes[..],
            stride,
        };
        picture::fill(&mut to, stride, rows, picture::neutral(bits), wide);
        let memory = gst::Memory::from_slice(bytes);
        state.neutral = Some((made, memory.clone()));
        Ok((memory, said))
    }

    /// Sets the output's format to `decoded`'s where it differs or
    /// downstream asks for it anew, and says the latency with it: the
    /// picture's layout, monochrome's taken as 4:2:0.
    fn negotiated(&self, decoded: &dav1d::Picture) -> Result<PixelLayout, gst::FlowError> {
        let locked = self.locked();
        let state = locked.as_ref().ok_or(gst::FlowError::Flushing)?;
        let (input, settled) = (state.input.clone(), state.negotiated);
        drop(locked);
        let coded = coded(decoded);
        let caps = input.caps().ok_or(gst::FlowError::NotNegotiated)?;
        let structure = caps.structure(0).ok_or(gst::FlowError::NotNegotiated)?;
        let info = input.info();
        let given = structure
            .has_field("colorimetry")
            .then(|| info.colorimetry());
        let rgb = picture::rgb(
            coded.matrix,
            given.map_or(video::VideoColorMatrix::Unknown, |given| given.matrix()),
        );
        let bits = decoded.bits_per_component().map_or(0, |bits| bits.0);
        let format = picture::format(decoded.pixel_layout(), bits, rgb)
            .ok_or(gst::FlowError::NotNegotiated)?;
        let colorimetry = picture::colorimetry(&coded, given.as_ref());
        let site = structure
            .has_field("chroma-site")
            .then_some(info.chroma_site());
        let site = picture::chroma_site(
            decoded.pixel_layout(),
            coded.location,
            site,
            info.chroma_site(),
        );
        let layout = match decoded.pixel_layout() {
            PixelLayout::I400 => PixelLayout::I420,
            layout => layout,
        };
        let element = self.obj();
        let current = element.output_state();
        // Downstream asking to be negotiated anew may read a video meta no
        // longer, which decides how the picture is handed on.
        let asked = element.src_pad().needs_reconfigure();
        let same = settled
            && !asked
            && current.as_ref().is_some_and(|current| {
                let info = current.info();
                (
                    info.format(),
                    info.width(),
                    info.height(),
                    info.colorimetry(),
                    info.chroma_site(),
                ) == (format, decoded.width(), decoded.height(), colorimetry, site)
            });
        if same {
            return Ok(layout);
        }
        let (width, height) = (decoded.width(), decoded.height());
        gst::debug!(CATEGORY, imp = self, "output {format:?} {width}x{height}");
        let mut state = element.set_output_state(format, width, height, Some(&input))?;
        let described = video::VideoInfo::builder_from_info(state.info())
            .colorimetry(&colorimetry)
            .chroma_site(site)
            .build()
            .ok()
            .ok_or(gst::FlowError::NotNegotiated)?;
        let rate = described.fps();
        state.set_info(described);
        element.negotiate(state)?;
        element.set_latency(picture::latency(picture::FRAME_DELAY, rate), None);
        self.locked()
            .iter_mut()
            .for_each(|state| state.negotiated = true);
        Ok(layout)
    }
}

/// `decoded`'s planes copied into `target`, a frame of the format
/// [`picture::format`] gives for `layout`: monochrome's chroma filled
/// neutral.
fn copied(
    decoded: &dav1d::Picture,
    layout: PixelLayout,
    target: &mut video::VideoFrameRef<&mut gst::BufferRef>,
) {
    let bits = decoded.bits_per_component().map_or(8, |bits| bits.0);
    let wide = bits > 8;
    let sample = if wide { 2 } else { 1 };
    for (index, component) in COMPONENTS.into_iter().enumerate() {
        let (samples, rows) = picture::plane(layout, decoded.width(), decoded.height(), index);
        let stride = target
            .plane_stride()
            .get(index)
            .map_or(0, |&stride| usize::try_from(stride).unwrap_or(0));
        let number = u32::try_from(index).unwrap_or(u32::MAX);
        let bytes = target.plane_data_mut(number).unwrap_or_default();
        let mut to = Rows { bytes, stride };
        if decoded.pixel_layout() == PixelLayout::I400 && index > 0 {
            picture::fill(
                &mut to,
                samples * sample,
                rows,
                picture::neutral(bits),
                wide,
            );
        } else {
            let plane = decoded.plane(component);
            let from = Rows {
                bytes: &*plane,
                stride: usize::try_from(decoded.stride(component)).unwrap_or(0),
            };
            picture::copy(&from, &mut to, samples * sample, rows);
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Av1Decoder {
    const NAME: &'static str = "AtomosAv1Decoder";
    type Type = super::Av1Decoder;
    type ParentType = video::VideoDecoder;
}

impl ObjectImpl for Av1Decoder {
    fn properties() -> &'static [glib::ParamSpec] {
        static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
            vec![
                glib::ParamSpecUInt64::builder("held")
                    .nick("Pictures held")
                    .blurb("dav1d's pictures a buffer downstream holds now")
                    .read_only()
                    .build(),
                glib::ParamSpecUInt64::builder("copied")
                    .nick("Pictures copied")
                    .blurb("The pictures written into a buffer of a pool, not lent")
                    .read_only()
                    .build(),
            ]
        });
        &PROPERTIES
    }

    fn property(&self, _id: usize, spec: &glib::ParamSpec) -> glib::Value {
        let held = spec.name() == "held";
        let counted = [&self.counts.copied, &self.counts.held][usize::from(held)];
        counted.load(Ordering::Relaxed).to_value()
    }
}

impl GstObjectImpl for Av1Decoder {}

impl ElementImpl for Av1Decoder {
    fn metadata() -> Option<&'static gst::subclass::ElementMetadata> {
        static METADATA: LazyLock<gst::subclass::ElementMetadata> = LazyLock::new(|| {
            gst::subclass::ElementMetadata::new(
                "AV1 decoder",
                "Codec/Decoder/Video",
                "Decodes AV1 with dav1d, as AV1 defines its pictures",
                "atomos",
            )
        });
        Some(&METADATA)
    }

    fn pad_templates() -> &'static [gst::PadTemplate] {
        static TEMPLATES: LazyLock<Vec<gst::PadTemplate>> = LazyLock::new(|| {
            let sink = gst::Caps::builder("video/x-av1")
                .field("stream-format", "obu-stream")
                .field("alignment", gst::List::new(["frame", "tu"]))
                .build();
            let source = video::VideoCapsBuilder::new().format_list(FORMATS).build();
            [
                (gst::PadDirection::Src, "src", source),
                (gst::PadDirection::Sink, "sink", sink),
            ]
            .into_iter()
            .filter_map(|(direction, name, caps)| {
                gst::PadTemplate::new(name, direction, gst::PadPresence::Always, &caps).ok()
            })
            .collect()
        });
        &TEMPLATES
    }
}

/// Every format [`picture::format`] hands a picture on in.
const FORMATS: [video::VideoFormat; 12] = [
    video::VideoFormat::I420,
    video::VideoFormat::Y42b,
    video::VideoFormat::Y444,
    video::VideoFormat::Gbr,
    video::VideoFormat::I42010le,
    video::VideoFormat::I42210le,
    video::VideoFormat::Y44410le,
    video::VideoFormat::Gbr10le,
    video::VideoFormat::I42012le,
    video::VideoFormat::I42212le,
    video::VideoFormat::Y44412le,
    video::VideoFormat::Gbr12le,
];

impl VideoDecoderImpl for Av1Decoder {
    fn stop(&self) -> Result<(), gst::ErrorMessage> {
        *self.locked() = None;
        self.parent_stop()
    }

    fn set_format(
        &self,
        input: &video::VideoCodecState<'static, video::video_codec_state::Readable>,
    ) -> Result<(), gst::LoggableError> {
        let refused = gst::loggable_error!(CATEGORY, "the last pictures were refused");
        self.forward(true).ok().ok_or(refused)?;
        let started = dav1d::Decoder::with_settings(&settings()).ok();
        let decoder = started.ok_or(gst::loggable_error!(CATEGORY, "dav1d would not start"))?;
        *self.locked() = Some(State {
            decoder,
            input: input.clone(),
            negotiated: false,
            sent: 0,
            neutral: None,
        });
        self.parent_set_format(input)
    }

    fn handle_frame(
        &self,
        frame: video::VideoCodecFrame,
    ) -> Result<gst::FlowSuccess, gst::FlowError> {
        let number = i64::from(frame.system_frame_number());
        let input = frame.input_buffer_owned().ok_or(gst::FlowError::Error)?;
        drop(frame);
        let data = input
            .into_mapped_buffer_readable()
            .ok()
            .ok_or(gst::FlowError::Error)?;
        // What an earlier frame left with dav1d, its pictures refused.
        self.settled(self.send_pending()?)?;
        self.settled(self.send(data, number)?)?;
        self.forward(false)?;
        Ok(gst::FlowSuccess::Ok)
    }

    fn decide_allocation(
        &self,
        query: &mut gst::query::Allocation,
    ) -> Result<(), gst::LoggableError> {
        let described = query.find_allocation_meta::<video::VideoMeta>().is_some();
        // The pool the base class takes is the answer's first.
        let mut pools = query.allocation_pools();
        let pooled = pools.next().is_some_and(|(pool, ..)| pool.is_some());
        let lending = described && !pooled;
        self.lending.store(lending, Ordering::Relaxed);
        let said = (lending, described, pooled);
        gst::info!(CATEGORY, imp = self, "lent, meta, pool: {said:?}");
        self.parent_decide_allocation(query)
    }

    fn flush(&self) -> bool {
        self.locked()
            .iter_mut()
            .for_each(|state| state.decoder.flush());
        true
    }

    fn drain(&self) -> Result<gst::FlowSuccess, gst::FlowError> {
        self.forward(true)?;
        self.parent_drain()
    }

    fn finish(&self) -> Result<gst::FlowSuccess, gst::FlowError> {
        self.forward(true)?;
        self.parent_finish()
    }
}
