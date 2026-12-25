// SPDX-License-Identifier: Apache-2.0

//! atomos's element fed by hand, as `GStreamer`'s own test harness feeds
//! an element: a stream's frames pushed into its sink pad one by one, and
//! what it hands on caught at a pad of the test's own, which reads a
//! video meta as every player's sink does. What a pipeline of a file does
//! not show: new caps in the middle of a stream, a frame dav1d refuses,
//! pictures refused downstream while dav1d holds data back, and pictures
//! held downstream, in dav1d's memory, until a flush lets them go.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_video as video;
use gstreamer_video::prelude::*;

use common::{atomos, counted, parsed};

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
