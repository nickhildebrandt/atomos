// SPDX-License-Identifier: Apache-2.0

//! atomos's element fed by hand, as `GStreamer`'s own test harness feeds
//! an element: a stream's frames pushed into its sink pad one by one, and
//! what it hands on caught at a pad of the test's own, which reads a
//! video meta as every player's sink does. What a pipeline of a file does
//! not show: new caps in the middle of a stream, a frame dav1d refuses,
//! pictures refused downstream while dav1d holds data back, and pictures
//! held downstream, in dav1d's memory, until a flush lets them go; and a
//! stream whose sequence header says a code point AV1 reserves, fed as a
//! demuxer hands a stream on without `av1parse`, read by the element
//! alone.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_video as video;
use gstreamer_video::prelude::*;

use common::sequence::{Field, ivf, unit_rewritten};
use common::{atomos, caps, counted, fixture, parsed, published};

/// What the catcher does with a picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Catch {
    /// Takes it and lets it go.
    Take,
    /// Takes it and holds it, as a queue downstream does, until a flush.
    Hold,
    /// Refuses it with an error.
    Refuse,
}

/// atomos's element, playing, its output linked to a pad of the test's
/// own that takes any format and reads a video meta, and the bus it posts
/// to.
struct Fed {
    /// The element.
    element: gst::Element,
    /// Every caps the element told its output, in turn.
    caught: Arc<Mutex<Vec<gst::Caps>>>,
    /// The pictures the catcher took.
    pictures: Arc<Mutex<usize>>,
    /// The pictures the catcher holds.
    held: Arc<Mutex<Vec<gst::Buffer>>>,
    /// Whether the catcher reads a video meta.
    described: Arc<AtomicBool>,
    /// Whether the catcher offers a pool of its own, as `glupload` offers
    /// the graphics card's buffers.
    pooled: Arc<AtomicBool>,
    /// The pool the catcher offered last.
    offered: Arc<Mutex<Option<gst::BufferPool>>>,
    /// The element's bus.
    bus: gst::Bus,
    /// The pad the element hands its pictures to.
    catcher: gst::Pad,
}

impl Fed {
    /// The element, each of its pictures caught as `catch` says.
    fn new(catch: Catch) -> Self {
        let element = atomos();
        let bus = gst::Bus::new();
        element.set_bus(Some(&bus));
        let caught = Arc::new(Mutex::new(Vec::new()));
        let pictures = Arc::new(Mutex::new(0));
        let held = Arc::new(Mutex::new(Vec::new()));
        let (kept, counted) = (Arc::clone(&caught), Arc::clone(&pictures));
        let (holding, flushed) = (Arc::clone(&held), Arc::clone(&held));
        let described = Arc::new(AtomicBool::new(true));
        let reading = Arc::clone(&described);
        let pooled = Arc::new(AtomicBool::new(false));
        let offering = Arc::clone(&pooled);
        let offered = Arc::new(Mutex::new(None));
        let kept_pool = Arc::clone(&offered);
        let catcher = gst::Pad::builder(gst::PadDirection::Sink)
            .name("catcher")
            .chain_function(move |_, _, buffer| {
                *counted.lock().unwrap_or_else(PoisonError::into_inner) += 1;
                match catch {
                    Catch::Take => Ok(gst::FlowSuccess::Ok),
                    Catch::Hold => {
                        holding
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(buffer);
                        Ok(gst::FlowSuccess::Ok)
                    }
                    Catch::Refuse => Err(gst::FlowError::Error),
                }
            })
            .query_function(move |pad, parent, query| match query.view_mut() {
                gst::QueryViewMut::Caps(caps) => {
                    caps.set_result(&gst::Caps::new_any());
                    true
                }
                gst::QueryViewMut::AcceptCaps(accept) => {
                    accept.set_result(true);
                    true
                }
                gst::QueryViewMut::Allocation(allocation) => {
                    if reading.load(Ordering::Relaxed) {
                        allocation.add_allocation_meta::<video::VideoMeta>(None);
                    }
                    let (caps, _) = allocation.get();
                    let size = caps
                        .and_then(|caps| video::VideoInfo::from_caps(caps).ok())
                        .map_or(0, |info| u32::try_from(info.size()).unwrap_or(u32::MAX));
                    if offering.load(Ordering::Relaxed) {
                        let pool = video::VideoBufferPool::new().upcast::<gst::BufferPool>();
                        allocation.add_allocation_pool(Some(&pool), size, 0, 0);
                        *kept_pool.lock().unwrap_or_else(PoisonError::into_inner) = Some(pool);
                    }
                    true
                }
                _ => gst::Pad::query_default(pad, parent, query),
            })
            .event_function(move |_, _, event| {
                match event.view() {
                    gst::EventView::Caps(caps) => kept
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(caps.caps_owned()),
                    gst::EventView::FlushStart(_) => flushed
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clear(),
                    _ => {}
                }
                true
            })
            .build();
        catcher
            .set_active(true)
            .unwrap_or_else(|error| panic!("the catcher: {}", atomos_error::said(&error)));
        element
            .static_pad("src")
            .unwrap_or_else(|| panic!("no output"))
            .link(&catcher)
            .unwrap_or_else(|error| panic!("the catcher: {}", atomos_error::said(&error)));
        element
            .set_state(gst::State::Playing)
            .unwrap_or_else(|error| panic!("playing: {}", atomos_error::said(&error)));
        let fed = Self {
            element,
            caught,
            pictures,
            held,
            described,
            pooled,
            offered,
            bus,
            catcher,
        };
        fed.event(gst::event::StreamStart::new("fed"));
        fed
    }

    /// `event` sent into the element.
    fn event(&self, event: gst::Event) {
        assert!(self.input().send_event(event), "an event refused");
    }

    /// The end of the stream sent into the element: whether it took it,
    /// which it does not where its last pictures are refused.
    fn ended(&self) -> bool {
        self.input().send_event(gst::event::Eos::new())
    }

    /// The element's input.
    fn input(&self) -> gst::Pad {
        self.element
            .static_pad("sink")
            .unwrap_or_else(|| panic!("no input"))
    }

    /// The stream's format told, `caps`, its segment after the first.
    fn told(&self, caps: &gst::Caps) {
        let first = self.input().current_caps().is_none();
        self.event(gst::event::Caps::new(caps));
        if first {
            self.event(gst::event::Segment::new(&gst::FormattedSegment::<
                gst::ClockTime,
            >::new()));
        }
    }

    /// Each of `buffers` pushed in, and what the element answered to each.
    fn fed(&self, buffers: &[gst::Buffer]) -> Vec<Result<gst::FlowSuccess, gst::FlowError>> {
        let input = self.input();
        buffers
            .iter()
            .map(|buffer| input.chain(buffer.clone()))
            .collect()
    }

    /// Every error the element posted.
    fn errors(&self) -> Vec<String> {
        std::iter::from_fn(|| self.bus.pop_filtered(&[gst::MessageType::Error]))
            .map(|message| match message.view() {
                gst::MessageView::Error(error) => {
                    format!("{} ({:?})", error.error(), error.debug())
                }
                _ => String::new(),
            })
            .collect()
    }

    /// The frame rate of every caps the element told its output.
    fn rates(&self) -> Vec<gst::Fraction> {
        self.caught
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(|caps| caps.structure(0)?.get::<gst::Fraction>("framerate").ok())
            .collect()
    }

    /// The caps the element told its output last.
    fn told_last(&self) -> Option<gst::Caps> {
        self.caught
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .cloned()
    }

    /// The pictures handed to the catcher.
    fn pictures(&self) -> usize {
        *self.pictures.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The catcher made to read a video meta no longer, and the element
    /// asked to negotiate its output anew, as a sink swapped downstream
    /// does.
    fn undescribed(&self) {
        self.described.store(false, Ordering::Relaxed);
        // The event marks the element's output to be negotiated anew; the
        // element passes it on upstream, where no pad of the test's takes
        // it, so its answer says nothing here.
        let _ = self.catcher.push_event(gst::event::Reconfigure::new());
    }

    /// The catcher made to offer a pool of its own, before the stream's
    /// format is told.
    fn pooling(&self) {
        self.pooled.store(true, Ordering::Relaxed);
    }

    /// Whether the pool the catcher offered was taken: set up by the
    /// element and active, its pictures written into it.
    fn its_pool_taken(&self) -> bool {
        self.offered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(gst::BufferPool::is_active)
    }

    /// The pictures the catcher holds.
    fn holding(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The element's count `name`: its pictures `held` or `copied`.
    fn counted(&self, name: &str) -> usize {
        usize::try_from(counted(&self.element, name)).unwrap_or(usize::MAX)
    }
}

impl Drop for Fed {
    fn drop(&mut self) {
        let _ = self.element.set_state(gst::State::Null);
    }
}

/// `caps` at `rate` frames a second.
fn rated(caps: &gst::Caps, rate: i32) -> gst::Caps {
    let mut caps = caps.clone();
    caps.make_mut()
        .set("framerate", gst::Fraction::new(rate, 1));
    caps
}

/// Verifies: R22.18. Technique: state-transition. Oracle: specification.
#[test]
fn new_caps_of_the_same_pictures_at_another_frame_rate_set_the_output_anew() {
    let (caps, buffers) = parsed("av1-1-b8-01-size-16x16.ivf");
    let fed = Fed::new(Catch::Take);
    fed.told(&rated(&caps, 30));
    assert!(fed.fed(&buffers).iter().all(Result::is_ok));
    fed.told(&rated(&caps, 60));
    assert!(fed.fed(&buffers).iter().all(Result::is_ok));
    assert!(fed.ended());
    assert_eq!(fed.pictures(), 2 * buffers.len());
    let rates = fed.rates();
    assert_eq!(rates.first(), Some(&gst::Fraction::new(30, 1)), "{rates:?}");
    assert_eq!(rates.last(), Some(&gst::Fraction::new(60, 1)), "{rates:?}");
    assert_eq!(fed.errors(), Vec::<String>::new());
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
#[test]
fn a_frame_dav1d_refuses_is_let_go_and_the_stream_goes_on() {
    let (caps, buffers) = parsed("av1-1-b8-01-size-16x16.ivf");
    let fed = Fed::new(Catch::Take);
    fed.told(&caps);
    // A frame header before any sequence header, which dav1d refuses:
    // an OBU of type 3 with its size, one byte of payload.
    let refused = gst::Buffer::from_slice([3 << 3 | 0b10, 1, 0]);
    assert_eq!(fed.fed(&[refused]), [Ok(gst::FlowSuccess::Ok)]);
    let decoder = fed
        .element
        .downcast_ref::<video::VideoDecoder>()
        .unwrap_or_else(|| panic!("no video decoder"));
    assert_eq!(decoder.frames().len(), 0, "the refused frame is held");
    assert!(fed.fed(&buffers).iter().all(Result::is_ok));
    assert!(fed.ended());
    assert_eq!(fed.pictures(), buffers.len());
    assert_eq!(fed.errors(), Vec::<String>::new());
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: invariant.
#[test]
fn pictures_refused_downstream_while_dav1d_holds_data_back_leave_it_ready_for_the_next_frame() {
    // Two frames of a stream in each buffer: dav1d stops at the first
    // picture it has ready and holds the rest back, to be handed again
    // before any new data -- here while a picture is refused downstream,
    // after which the next buffer comes all the same.
    let (caps, buffers) = parsed("av1-1-b8-23-film_grain-50.ivf");
    let paired: Vec<gst::Buffer> = buffers
        .chunks(2)
        .map(|pair| {
            let bytes: Vec<u8> = pair
                .iter()
                .flat_map(|buffer| {
                    buffer
                        .map_readable()
                        .map_or_else(|_| Vec::new(), |map| map.as_slice().to_vec())
                })
                .collect();
            gst::Buffer::from_mut_slice(bytes)
        })
        .collect();
    let fed = Fed::new(Catch::Refuse);
    fed.told(&caps);
    let answers: Vec<_> = (0..3).flat_map(|_| fed.fed(&paired)).collect();
    let _ = fed.ended();
    assert!(
        answers.contains(&Err(gst::FlowError::Error)),
        "nothing refused: {answers:?}"
    );
    assert_eq!(fed.errors(), Vec::<String>::new(), "{answers:?}");
}

/// Verifies: R22.18. Technique: state-transition. Oracle: invariant.
#[test]
fn pictures_held_downstream_stay_in_dav1d_s_memory_until_a_flush_lets_them_go() {
    // Every picture of a stream held at once, as a full queue before a
    // sink holds them: dav1d decodes on, its pool grown by what is held,
    // and no picture is copied; a flush, which empties the queue, lets
    // every one go.
    let (caps, buffers) = parsed("av1-1-b10-23-film_grain-50.ivf");
    let fed = Fed::new(Catch::Hold);
    fed.told(&caps);
    assert!(fed.fed(&buffers).iter().all(Result::is_ok));
    assert!(fed.ended());
    assert_eq!(fed.holding(), buffers.len());
    assert_eq!(fed.counted("held"), buffers.len());
    assert_eq!(fed.counted("copied"), 0);
    fed.event(gst::event::FlushStart::new());
    fed.event(gst::event::FlushStop::new(true));
    assert_eq!(fed.holding(), 0);
    assert_eq!(fed.counted("held"), 0);
    assert_eq!(fed.errors(), Vec::<String>::new());
}

/// Verifies: R22.18. Technique: state-transition. Oracle: specification.
#[test]
fn a_downstream_that_stops_reading_a_video_meta_is_given_copies_from_the_next_picture() {
    // dav1d holds some frames back: the pictures handed on before the
    // request are lent, every one after it copied.
    let (caps, buffers) = parsed("av1-1-b8-23-film_grain-50.ivf");
    let fed = Fed::new(Catch::Take);
    fed.told(&caps);
    assert!(fed.fed(&buffers).iter().all(Result::is_ok));
    let lent = fed.pictures();
    assert!(lent > 0, "no picture before the request");
    assert_eq!(fed.counted("copied"), 0);
    fed.undescribed();
    assert!(fed.fed(&buffers).iter().all(Result::is_ok));
    assert!(fed.ended());
    assert_eq!(fed.pictures(), 2 * buffers.len());
    assert_eq!(fed.counted("copied"), 2 * buffers.len() - lent);
    assert_eq!(fed.errors(), Vec::<String>::new());
}

/// Verifies: R22.18. Technique: partition. Oracle: specification.
#[test]
fn a_downstream_that_offers_a_pool_of_its_own_is_written_into_it_and_lent_nothing() {
    // As `glupload` offers the graphics card's buffers: the write into
    // them is the upload, where a picture lent would be copied into them
    // all the same.
    let (caps, buffers) = parsed("av1-1-b10-23-film_grain-50.ivf");
    let fed = Fed::new(Catch::Hold);
    fed.pooling();
    fed.told(&caps);
    assert!(fed.fed(&buffers).iter().all(Result::is_ok));
    assert!(fed.ended());
    assert_eq!(fed.holding(), buffers.len());
    assert!(fed.its_pool_taken(), "the catcher's pool not taken");
    assert_eq!(fed.counted("copied"), buffers.len());
    assert_eq!(fed.counted("held"), 0);
    assert_eq!(fed.errors(), Vec::<String>::new());
}

/// A stream of temporal units as a demuxer says it without `av1parse`:
/// nothing of its colour, so that what the element hands on is what the
/// sequence header says.
const UNITS: &str = "video/x-av1, stream-format=(string)obu-stream, alignment=(string)tu";

/// The libaom vector the reserved code points are written into: 8 bits,
/// 4:2:0, no colour description, chroma sample position 0 (unknown).
const SMALLEST: &str = "av1-1-b8-01-size-16x16.ivf";

/// `SMALLEST` with `field` of its sequence header set to `value`, fed to
/// atomos's element unit by unit: played whole -- every unit taken, the
/// end taken, every picture handed on, no error posted, a panic caught by
/// gstreamer-rs least of all, which would have aborted a program built as
/// atomos releases them -- and handed on with the colorimetry and the
/// chroma site its output's caps say.
fn plays_whole(field: Field, value: u32) -> (Option<String>, Option<String>) {
    let fed = Fed::new(Catch::Take);
    let file = std::fs::read(fixture(SMALLEST))
        .unwrap_or_else(|error| panic!("{SMALLEST}: {}", atomos_error::said(&error)));
    let (_, frames) = ivf(&file).unwrap_or_else(|| panic!("{SMALLEST} is no IVF file"));
    let units: Vec<gst::Buffer> = frames
        .iter()
        .map(|frame| gst::Buffer::from_mut_slice(unit_rewritten(frame, field, value)))
        .collect();
    assert!(
        units.iter().zip(&frames).any(|(unit, frame)| unit
            .map_readable()
            .is_ok_and(|unit| unit.as_slice() != *frame)),
        "{field:?} {value}: no sequence header rewritten"
    );
    fed.told(&caps(UNITS));
    let answers = fed.fed(&units);
    assert!(answers.iter().all(Result::is_ok), "{answers:?}");
    assert!(fed.ended(), "the end refused");
    assert_eq!(fed.errors(), Vec::<String>::new());
    assert_eq!(fed.pictures(), published(SMALLEST).len());
    let told = fed.told_last().unwrap_or_else(|| panic!("no caps told"));
    let structure = told
        .structure(0)
        .unwrap_or_else(|| panic!("empty caps: {told}"));
    let field_of = |name: &str| structure.get::<String>(name).ok();
    (field_of("colorimetry"), field_of("chroma-site"))
}

/// Every value of `field` in `values` plays whole, handed on with
/// `expected`'s colorimetry and chroma site.
fn each_plays_whole(field: Field, values: &[u32], expected: (Option<&str>, Option<&str>)) {
    let expected = (expected.0.map(str::to_owned), expected.1.map(str::to_owned));
    for &value in values {
        assert_eq!(plays_whole(field, value), expected, "{field:?} {value}");
    }
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
#[test]
fn reserved_colour_primaries_are_read_as_unspecified_and_the_stream_plays_whole() {
    // `color_primaries` reserved by ITU-T H.273, in a colour description
    // the header did not carry: 0, 3 and 13 to 21, at each of which
    // dav1d's wrapper 0.11.1 aborted the player on the first picture, and
    // 23 and 255, which it read as unspecified already.
    let mut values: Vec<u32> = vec![0, 3];
    values.extend(13..=21);
    values.extend([23, 255]);
    each_plays_whole(Field::Primaries, &values, (Some("bt709"), Some("jpeg")));
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
#[test]
fn a_reserved_transfer_is_read_as_unspecified_and_the_stream_plays_whole() {
    // `transfer_characteristics` reserved: 0 and 3, which 0.11.1 aborted
    // at, and 19 and 255.
    each_plays_whole(
        Field::Transfer,
        &[0, 3, 19, 255],
        (Some("bt709"), Some("jpeg")),
    );
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
#[test]
fn a_reserved_matrix_is_read_as_unspecified_and_the_stream_plays_whole() {
    // `matrix_coefficients` reserved: 3, which 0.11.1 aborted at, and 15
    // and 255.
    each_plays_whole(Field::Matrix, &[3, 15, 255], (Some("bt709"), Some("jpeg")));
}

/// Verifies: R22.18. Technique: fault-injection. Oracle: specification.
#[test]
fn a_reserved_chroma_sample_position_leaves_the_site_to_the_caps_and_the_stream_plays_whole() {
    // `chroma_sample_position` 3, reserved: two bits of the header, where
    // the vector says 0 (unknown), which the `dav1d` crate reads as the
    // centre. The caps say no site, so none is said.
    each_plays_whole(Field::ChromaPosition, &[3], (Some("bt709"), None));
}
