// SPDX-License-Identifier: GPL-3.0-or-later

//! The bell: the one sound of a person's session that an alarm or a timer
//! rings with (decision 0138), rung once or again and again until it is
//! stopped (GNOME Clocks 51.0's `Utils.Bell`, `src/utils.vala`).
//!
//! The sound's bytes are the Clocks' own, from their GResource (decision
//! 0109); `GStreamer` plays them, started only when something rings:
//! `giostreamsrc` reads them from memory, `oggdemux` and `vorbisdec` decode
//! the Ogg Vorbis they are, and `pulsesink` plays them on the session's
//! sound server, by the `PulseAudio` protocol PipeWire's server speaks, as
//! the Camera's shutter sounds -- or `fakesink`, in time and silent, for a
//! test. Not `autoaudiosink`, which takes the first sink of the highest
//! rank that opens: at the server's restart that was OpenAL Soft's sink, a
//! client of PipeWire's own in the bell's process, its stream a game's,
//! held to the one sink there was then (`media.role` `Game`,
//! `target.object`; measurement 0363).
//!
//! A bell rung again starts from the beginning. A sound that is to go on
//! plays in one pipeline for the whole ring: once it prerolled, it is
//! sought to its start as a segment, whose end the pipeline says in place
//! of its end of stream, and each such end seeks it to its start again --
//! so that it holds one stream on the sound server from its first sound to
//! its stop, as a player's looping sound does. A pipeline made anew for
//! each repeat made a stream anew about every second, and so one while
//! WirePlumber restarted and the graph had no sink: refused (`Failed to
//! connect stream: No such entity`, which silenced the bell), or left
//! unlinked until the ring ended, the successor's links of every other
//! stream waiting with it (measurement 0363).
//!
//! A bell rings on through its sound server's restart (measurement 0363):
//! where the sink that played it says it lost its server -- `pulsesink`'s
//! "Connection terminated" as PipeWire's `PulseAudio` server ends -- the
//! sound is played again by a new pipeline, whose sink connects to the
//! server's socket, which the person's manager holds and starts the
//! server's successor on -- the pipeline that lost it stopped first, so
//! that its connection, which `pulsesink` shares among the sinks of a
//! program, is gone before its successor connects. Once, until the sound
//! played anew reaches its end: a sink that loses its server again before
//! it is one that cannot play, as is a sink that fails before it ever
//! played; these, and any other part's failure, silence the bell and say
//! so.
//!
//! An alarm's bell fades in (the owner, 2026-12-22): its `volume` element,
//! `loudness`, starts at [`FADE_FLOOR`] and rises to full over the fade, by
//! the time since the bell was rung -- a repeat of the sound goes on where
//! the curve was. The rise is linear on the cubic volume scale
//! `GStreamer`'s `GstStreamVolume` names for a slider, which follows the
//! ear's sense of loudness more closely than the amplitude does
//! ([`loudness`]). Each buffer sets it as it passes the element, by a probe
//! on the element's sink pad, so that the bell is woken by nothing but its
//! own sound, and the probe is gone once the sound is full. A timer's bell
//! does not fade.

use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use gstreamer::prelude::*;

use crate::journal;

/// The resource path the sounds are under.
const SOUNDS: &str = "/de/ts13/atomos/Clocks/sounds";

/// What the bell's pipeline names its sink.
const SPEAKERS: &str = "speakers";

/// Bytes aligned as GLib reads a resource in place.
#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// The Clocks' compiled resource, whose sounds the bell rings.
static BUNDLE: &Aligned<[u8]> = &Aligned(*include_bytes!(
    "../../atomos-clocks/data/resources/clocks.gresource"
));

/// Where a bell is heard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sink {
    /// The session's speakers: its sound server's default sink.
    Speakers,
    /// Nowhere, in time: what a test rings into.
    Silent,
}

impl Sink {
    /// The element's description.
    fn word(self) -> &'static str {
        match self {
            Self::Speakers => "pulsesink",
            Self::Silent => "fakesink sync=true",
        }
    }
}

/// Why a bell could not ring.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `GStreamer` could not be started.
    #[error("GStreamer could not be started")]
    Started(#[source] glib::Error),
    /// The resource holds no such sound.
    #[error("the Clocks have no sound {file}")]
    Unknown {
        /// The sound's file.
        file: String,
        /// GIO's lookup.
        #[source]
        source: glib::Error,
    },
    /// The pipeline's description was refused.
    #[error("the bell's pipeline could not be made")]
    Pipeline(#[source] glib::Error),
    /// The pipeline made is not the one described: no source named
    /// `sound`, or no bus.
    #[error("the bell's pipeline has no {part}")]
    Incomplete {
        /// What it lacks.
        part: &'static str,
    },
    /// Its bus could not be watched.
    #[error("the bell's pipeline could not be watched")]
    Watched(#[source] glib::BoolError),
    /// The pipeline would not play.
    #[error("the bell's pipeline would not play")]
    Playing(#[source] gstreamer::StateChangeError),
    /// The pipeline failed as it played: the sound did not decode, or the
    /// sink went away.
    #[error("the bell's sound failed as it played")]
    Played(#[source] glib::Error),
    /// The sound that is to go on could not be sought to its start.
    #[error("the bell's sound could not be played again from its start")]
    Repeated(#[source] glib::BoolError),
    /// The sound that is to go on ended its stream: its segment's end
    /// seeks it to its start, and no end of stream comes while it rings.
    #[error("the bell's sound ended where it was to go on")]
    Ended,
}

/// Where a fading bell's loudness starts, on the cubic volume scale: a
/// sound that can be heard in a quiet bedroom, about 17 dB below full.
pub const FADE_FLOOR: f64 = 0.15;

/// The loudness of a bell that fades in over `fade`, `elapsed` after it was
/// rung, as the `volume` element's linear factor: from [`FADE_FLOOR`] to 1
/// on the cubic scale, linearly over the fade, and 1 from its end on -- the
/// cubic scale's value cubed, as `gst_stream_volume_convert_volume` turns a
/// cubic volume into a linear one. A fade of nothing is full at once.
#[must_use]
pub fn loudness(elapsed: Duration, fade: Duration) -> f64 {
    if elapsed >= fade {
        return 1.0;
    }
    let progress = elapsed.as_secs_f64() / fade.as_secs_f64();
    (FADE_FLOOR + (1.0 - FADE_FLOOR) * progress).powi(3)
}

/// A fade in: when the bell was rung, and over how long.
#[derive(Debug, Clone, Copy)]
struct Fade {
    /// When the bell was rung.
    began: Instant,
    /// How long it takes to be full.
    over: Duration,
}

impl Fade {
    /// The loudness now.
    fn now(self) -> f64 {
        loudness(self.began.elapsed(), self.over)
    }
}

/// What rings.
#[derive(Debug)]
struct Ringing {
    /// The pipeline.
    pipeline: gstreamer::Element,
    /// The watch on its bus, which ends with it.
    _watch: gstreamer::bus::BusWatchGuard,
}

impl Drop for Ringing {
    fn drop(&mut self) {
        let _ = self.pipeline.set_state(gstreamer::State::Null);
    }
}

/// What a bell calls when it falls silent by itself.
type Silenced = Box<dyn Fn()>;

/// A bell, ringing or not.
pub struct Bell {
    /// Where it is heard.
    sink: Sink,
    /// What rings, while it rings.
    ringing: RefCell<Option<Ringing>>,
    /// What is called when it falls silent by itself: a sound played to
    /// its end, or one that failed.
    silenced: RefCell<Option<Silenced>>,
    /// How many times a sound began to play, its repeats included.
    plays: Cell<u64>,
    /// Whether the pipeline that rings has played: reached `PLAYING`, so
    /// that a failure of its sink after it is a server lost, and one before
    /// it a sink that cannot play.
    sounded: Cell<bool>,
    /// Whether the sound was played again on a new connection since it last
    /// reached its end: a second loss before it silences the bell.
    reconnected: Cell<bool>,
    /// Whether the pipeline that rings a sound that is to go on was sought
    /// to its start as a segment: once, as it first prerolled.
    looped: Cell<bool>,
}

impl std::fmt::Debug for Bell {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Bell")
            .field("sink", &self.sink)
            .field("ringing", &self.ringing)
            .field("plays", &self.plays)
            .field("sounded", &self.sounded)
            .field("reconnected", &self.reconnected)
            .field("looped", &self.looped)
            .finish_non_exhaustive()
    }
}

impl Bell {
    /// A bell heard at `sink`, silent.
    #[must_use]
    pub fn new(sink: Sink) -> Self {
        Self {
            sink,
            ringing: RefCell::new(None),
            silenced: RefCell::new(None),
            plays: Cell::new(0),
            sounded: Cell::new(false),
            reconnected: Cell::new(false),
            looped: Cell::new(false),
        }
    }

    /// Calls `then` whenever the bell falls silent by itself -- its sound
    /// played to its end, or failed -- in place of what was called before;
    /// not when it is stopped.
    pub fn connect_silenced(&self, then: impl Fn() + 'static) {
        self.silenced.replace(Some(Box::new(then)));
    }

    /// Rings the sound `file` (`toys.oga`), again and again where `repeat`,
    /// after stopping what rang before, fading in over `fade` where it is
    /// given.
    ///
    /// # Errors
    ///
    /// [`Error`] where `GStreamer`, the sound or its pipeline fails; the bell
    /// is then silent.
    pub fn ring(
        self: &std::rc::Rc<Self>,
        file: &str,
        repeat: bool,
        fade: Option<Duration>,
    ) -> Result<(), Error> {
        self.stop();
        started()?;
        self.reconnected.set(false);
        let fade = fade.map(|over| Fade {
            began: Instant::now(),
            over,
        });
        self.play(&sound(file)?, repeat, fade)
    }

    /// Plays `bytes`, again and again in the same pipeline where `repeat`,
    /// fading in by `fade`.
    fn play(
        self: &std::rc::Rc<Self>,
        bytes: &glib::Bytes,
        repeat: bool,
        fade: Option<Fade>,
    ) -> Result<(), Error> {
        let pipeline = pipeline(self.sink, bytes)?;
        if let Some(fade) = fade {
            faded(&pipeline, fade)?;
        }
        let weak = std::rc::Rc::downgrade(self);
        let sound = bytes.clone();
        let bus = pipeline.bus().ok_or(Error::Incomplete { part: "bus" })?;
        // The bell owns the watch; one gone ends it.
        let watch = bus
            .add_watch_local(move |_, message| {
                weak.upgrade().map_or(glib::ControlFlow::Break, |bell| {
                    bell.heard(message, &sound, repeat, fade);
                    glib::ControlFlow::Continue
                })
            })
            .map_err(Error::Watched)?;
        // Held first, so that one that would not play is set to null as
        // it is dropped.
        let ringing = Ringing {
            pipeline,
            _watch: watch,
        };
        self.sounded.set(false);
        self.looped.set(false);
        ringing
            .pipeline
            .set_state(gstreamer::State::Playing)
            .map_err(Error::Playing)?;
        self.ringing.replace(Some(ringing));
        self.plays.set(self.plays.get().saturating_add(1));
        Ok(())
    }

    /// How many times a sound began to play, its repeats included.
    #[must_use]
    pub fn plays(&self) -> u64 {
        self.plays.get()
    }

    /// Stops ringing.
    pub fn stop(&self) {
        drop(self.ringing.take());
    }

    /// Whether it rings: rung, and neither stopped nor played to its end.
    #[must_use]
    pub fn is_ringing(&self) -> bool {
        self.ringing.borrow().is_some()
    }

    /// What the pipeline's bus said: that it plays; that it first prerolled,
    /// which seeks a sound that is to go on to its start as a segment; that
    /// segment's end, which seeks it there again, without a flush; the end
    /// of a sound rung once, which silences the bell; its sink's word that
    /// it lost its server after it played, which plays the sound again on a
    /// new connection and says so, once until it reaches its end; or another
    /// error -- or a sound that would not play again -- which the journal
    /// hears, and which silences it.
    fn heard(
        self: &std::rc::Rc<Self>,
        message: &gstreamer::Message,
        sound: &glib::Bytes,
        repeat: bool,
        fade: Option<Fade>,
    ) {
        let played = match message.view() {
            gstreamer::MessageView::StateChanged(changed)
                if changed.current() == gstreamer::State::Playing
                    && self.is_the_pipeline(message) =>
            {
                self.sounded.set(true);
                Ok(())
            }
            gstreamer::MessageView::Error(error)
                if self.sounded.get()
                    && !self.reconnected.get()
                    && self.said_by_the_sink(message) =>
            {
                self.reconnected.set(true);
                journal::failed(
                    Priority::Notice,
                    "the bell's sound server went, and it rings on with its successor",
                    &Error::Played(error.error()),
                );
                self.stop();
                self.play(sound, repeat, fade)
            }
            gstreamer::MessageView::AsyncDone(_)
                if repeat && !self.looped.get() && self.is_the_pipeline(message) =>
            {
                self.looped.set(true);
                self.sought(gstreamer::SeekFlags::FLUSH | gstreamer::SeekFlags::SEGMENT)
            }
            gstreamer::MessageView::SegmentDone(_) if self.is_the_pipeline(message) => {
                self.reconnected.set(false);
                self.plays.set(self.plays.get().saturating_add(1));
                self.sought(gstreamer::SeekFlags::SEGMENT)
            }
            gstreamer::MessageView::Eos(_) if repeat => Err(Error::Ended),
            gstreamer::MessageView::Eos(_) => {
                self.fell_silent();
                Ok(())
            }
            gstreamer::MessageView::Error(error) => Err(Error::Played(error.error())),
            _ => Ok(()),
        };
        if let Err(error) = played {
            journal::failed(Priority::Warning, "the bell fell silent", &error);
            self.fell_silent();
        }
    }

    /// The ringing pipeline sought to the sound's start by `flags`: the
    /// whole sound as a segment, whose end the pipeline says.
    fn sought(&self, flags: gstreamer::SeekFlags) -> Result<(), Error> {
        self.ringing.borrow().as_ref().map_or(Ok(()), |ringing| {
            ringing
                .pipeline
                .seek_simple(flags, gstreamer::ClockTime::ZERO)
                .map_err(Error::Repeated)
        })
    }

    /// Whether `message` is the ringing pipeline's own.
    fn is_the_pipeline(&self, message: &gstreamer::Message) -> bool {
        self.ringing.borrow().as_ref().is_some_and(|ringing| {
            message
                .src()
                .is_some_and(|source| source == ringing.pipeline.upcast_ref::<gstreamer::Object>())
        })
    }

    /// Whether `message` comes from the ringing pipeline's sink,
    /// `speakers`, or a part of it.
    fn said_by_the_sink(&self, message: &gstreamer::Message) -> bool {
        self.ringing
            .borrow()
            .as_ref()
            .and_then(|ringing| {
                ringing
                    .pipeline
                    .downcast_ref::<gstreamer::Bin>()
                    .and_then(|bin| bin.by_name(SPEAKERS))
            })
            .zip(message.src())
            .is_some_and(|(sink, source)| {
                source == sink.upcast_ref::<gstreamer::Object>() || source.has_as_ancestor(&sink)
            })
    }

    /// The bell fell silent by itself: it stops, and says so.
    fn fell_silent(&self) {
        self.stop();
        if let Some(then) = self.silenced.borrow().as_ref() {
            then();
        }
    }
}

/// Whether `GStreamer` was started, as the program starts it first in its
/// `main` (`atomos_gstreamer`).
fn started() -> Result<(), Error> {
    atomos_gstreamer::started().map_err(Error::Started)
}

/// A sound's bytes, from the Clocks' resource.
fn sound(file: &str) -> Result<glib::Bytes, Error> {
    let path = format!("{SOUNDS}/{file}");
    gio::Resource::from_data(&glib::Bytes::from_static(&BUNDLE.0))
        .and_then(|resource| resource.lookup_data(&path, gio::ResourceLookupFlags::NONE))
        .map_err(|source| Error::Unknown {
            file: file.to_owned(),
            source,
        })
}

/// The pipeline that plays `bytes` at `sink`, through the `volume` element
/// a fade sets, `loudness`, full unless a fade sets it.
fn pipeline(sink: Sink, bytes: &glib::Bytes) -> Result<gstreamer::Element, Error> {
    let description = format!(
        "giostreamsrc name=sound ! oggdemux ! vorbisdec ! audioconvert ! volume name=loudness \
         ! audioconvert ! audioresample ! {} name={SPEAKERS}",
        sink.word()
    );
    let pipeline = gstreamer::parse::launch(&description).map_err(Error::Pipeline)?;
    let source = pipeline
        .downcast_ref::<gstreamer::Bin>()
        .and_then(|bin| bin.by_name("sound"))
        .ok_or(Error::Incomplete { part: "source" })?;
    source.set_property("stream", gio::MemoryInputStream::from_bytes(bytes));
    Ok(pipeline)
}

/// Fades `pipeline`'s sound in by `fade`: its loudness set to the fade's
/// now before it plays, and again by every buffer that reaches the
/// `volume` element, until the sound is full, when the probe goes.
fn faded(pipeline: &gstreamer::Element, fade: Fade) -> Result<(), Error> {
    let volume = pipeline
        .downcast_ref::<gstreamer::Bin>()
        .and_then(|bin| bin.by_name("loudness"))
        .ok_or(Error::Incomplete { part: "volume" })?;
    let pad = volume.static_pad("sink").ok_or(Error::Incomplete {
        part: "volume's sink",
    })?;
    volume.set_property("volume", fade.now());
    // The probe holds the element weakly, which holds the probe's pad; its
    // identifier is not kept: removing itself is its own answer, and it
    // goes with the pipeline otherwise.
    let _ = pad.add_probe(
        gstreamer::PadProbeType::BUFFER,
        glib::clone!(
            #[weak]
            volume,
            #[upgrade_or]
            gstreamer::PadProbeReturn::Remove,
            move |_, _| {
                let now = fade.now();
                volume.set_property("volume", now);
                if now >= 1.0 {
                    gstreamer::PadProbeReturn::Remove
                } else {
                    gstreamer::PadProbeReturn::Ok
                }
            }
        ),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use atomos_clocks_model::sound::{Sound, TIMER_SOUND};
    use atomos_testkit::timeout::Timeout;
    use gstreamer::prelude::*;

    use super::{Bell, Error, FADE_FLOOR, Sink, loudness, sound};

    /// The shortest sound of the Clocks, 0.37 s long.
    const SHORT: &str = "crossing-bell.oga";

    /// A sound that plays for twelve seconds, longer than any test waits.
    const LONG: &str = "school-bell.oga";

    /// Runs the thread's context until `done`, for an answer's bound at
    /// most.
    fn until(context: &glib::MainContext, what: &str, mut done: impl FnMut() -> bool) {
        let began = Instant::now();
        while !done() {
            assert!(
                began.elapsed() < Timeout::Answer.duration(),
                "{what} within {:?}",
                Timeout::Answer.duration()
            );
            context.iteration(true);
        }
    }

    /// A bell at the silent sink that counts how often it fell silent by
    /// itself.
    fn counted() -> (Rc<Bell>, Rc<Cell<u32>>) {
        atomos_gstreamer::start();
        let bell = Rc::new(Bell::new(Sink::Silent));
        let silenced = Rc::new(Cell::new(0));
        let count = Rc::clone(&silenced);
        bell.connect_silenced(move || count.set(count.get() + 1));
        (bell, silenced)
    }

    /// The name of the pipeline that rings: each one made anew has a name
    /// of its own.
    fn playing(bell: &Bell) -> Option<String> {
        bell.ringing
            .borrow()
            .as_ref()
            .map(|ringing| ringing.pipeline.name().to_string())
    }

    /// The loudness the bell's `volume` element is set to, while it rings.
    fn loud(bell: &Bell) -> Option<f64> {
        bell.ringing.borrow().as_ref().and_then(|ringing| {
            ringing
                .pipeline
                .downcast_ref::<gstreamer::Bin>()
                .and_then(|bin| bin.by_name("loudness"))
                .map(|volume| volume.property::<f64>("volume"))
        })
    }

    #[test]
    fn the_fade_rises_from_its_floor_to_full_and_stays_there() {
        let fade = Duration::from_secs(30);
        assert!((loudness(Duration::ZERO, fade) - FADE_FLOOR.powi(3)).abs() < 1e-12);
        assert!((loudness(fade / 2, fade) - 0.575_f64.powi(3)).abs() < 1e-12);
        assert!((loudness(fade, fade) - 1.0).abs() < f64::EPSILON);
        assert!((loudness(fade * 2, fade) - 1.0).abs() < f64::EPSILON);
        assert!(
            (loudness(Duration::ZERO, Duration::ZERO) - 1.0).abs() < f64::EPSILON,
            "a fade of nothing is full at once"
        );
    }

    #[test]
    fn the_fade_never_falls_and_stays_between_its_floor_and_full() {
        // Every fade from a millisecond to two minutes, each read every
        // millisecond-step of a hundredth of it to twice its length.
        for fade in [1_u64, 7, 250, 1_000, 30_000, 59_999, 120_000] {
            let fade = Duration::from_millis(fade);
            let mut before = 0.0;
            for step in 0..=200_u32 {
                let now = loudness(fade * step / 100, fade);
                assert!(now >= before, "{fade:?} at {step}: {now} below {before}");
                assert!(now >= FADE_FLOOR.powi(3) - 1e-12 && now <= 1.0);
                before = now;
            }
            assert!((before - 1.0).abs() < f64::EPSILON);
        }
    }

    #[test]
    fn an_alarm_s_bell_starts_quiet_and_rises_across_its_repeats() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                atomos_gstreamer::start();
                let bell = Rc::new(Bell::new(Sink::Silent));
                bell.ring(SHORT, true, Some(Duration::from_secs(60)))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let start = loud(&bell).unwrap_or(1.0);
                assert!(
                    start < 0.01,
                    "it starts at its floor, before a buffer: {start}"
                );
                until(&context, "the loudness risen", || {
                    loud(&bell).is_some_and(|now| now > start)
                });
                until(&context, "the sound played again", || bell.plays() > 1);
                let again = loud(&bell).unwrap_or(0.0);
                assert!(
                    again > start && again < 1.0,
                    "a repeat goes on where the curve was: {again}"
                );
                bell.stop();
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_fade_that_ended_leaves_the_bell_full_and_a_timer_s_bell_is_full_at_once() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                atomos_gstreamer::start();
                let bell = Rc::new(Bell::new(Sink::Silent));
                bell.ring(SHORT, true, Some(Duration::from_millis(100)))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(&context, "the sound played again", || bell.plays() > 1);
                assert_eq!(loud(&bell), Some(1.0), "past its fade, full");
                bell.ring(SHORT, false, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                assert_eq!(loud(&bell), Some(1.0), "a timer's bell does not fade");
                bell.stop();
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_sound_played_to_its_end_falls_silent_and_says_so_once() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                // Without anything to call, too.
                atomos_gstreamer::start();
                let alone = Rc::new(Bell::new(Sink::Silent));
                alone
                    .ring(SHORT, false, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(&context, "the sound's end", || !alone.is_ringing());
                let (bell, silenced) = counted();
                bell.ring(SHORT, false, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(&context, "the sound's end", || !bell.is_ringing());
                assert_eq!(silenced.get(), 1);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_repeating_sound_is_played_again_at_its_end_until_it_is_stopped() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (bell, silenced) = counted();
                bell.ring(SHORT, true, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let first = playing(&bell);
                assert!(first.is_some());
                assert_eq!(bell.plays(), 1);
                until(&context, "the sound played twice again", || {
                    bell.plays() > 2
                });
                assert!(bell.is_ringing());
                assert_eq!(
                    playing(&bell),
                    first,
                    "its repeats in its one pipeline, and so on its one stream"
                );
                bell.stop();
                assert!(!bell.is_ringing());
                assert_eq!(silenced.get(), 0, "stopped is not fallen silent");
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_sound_that_fails_as_it_plays_silences_the_bell() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (bell, silenced) = counted();
                super::started().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                bell.play(
                    &glib::Bytes::from_static(b"no Ogg Vorbis at all"),
                    true,
                    None,
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(&context, "the failure", || !bell.is_ringing());
                assert_eq!(silenced.get(), 1);
                assert_eq!(
                    atomos_error::said(&Error::Played(glib::Error::new(
                        glib::FileError::Failed,
                        "x"
                    ))),
                    "the bell's sound failed as it played: x"
                );
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// The ringing pipeline's part `name`.
    fn part(bell: &Bell, name: &str) -> gstreamer::Element {
        bell.ringing
            .borrow()
            .as_ref()
            .and_then(|ringing| {
                ringing
                    .pipeline
                    .downcast_ref::<gstreamer::Bin>()
                    .and_then(|bin| bin.by_name(name))
            })
            .unwrap_or_else(|| panic!("no {name} rings"))
    }

    /// `element`'s word that it failed, as `pulsesink` says it when
    /// PipeWire's `PulseAudio` server ends (measurement 0363).
    fn lost(element: &gstreamer::Element) {
        let posted = element.post_message(
            gstreamer::message::Error::builder(
                gstreamer::ResourceError::Failed,
                "pa_stream_writable_size() failed: Connection terminated",
            )
            .src(element)
            .build(),
        );
        assert!(posted.is_ok(), "posted on its bus");
    }

    #[test]
    fn a_bell_whose_sink_lost_its_server_after_it_played_rings_on() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                // Rung once, not again: only the loss plays it again, as
                // the sound is far from its end.
                let (bell, silenced) = counted();
                bell.ring(LONG, false, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(&context, "the bell plays", || bell.sounded.get());
                let first = playing(&bell);
                lost(&part(&bell, super::SPEAKERS));
                until(&context, "the bell rung on", || {
                    playing(&bell) != first && bell.sounded.get()
                });
                assert!(bell.is_ringing());
                assert_eq!(silenced.get(), 0, "it never fell silent");
                assert_eq!(bell.plays(), 2, "played again");
                // Lost again before the sound came to its end: a sink that
                // cannot play, which silences the bell once.
                lost(&part(&bell, super::SPEAKERS));
                until(&context, "the bell silent", || !bell.is_ringing());
                assert_eq!((silenced.get(), bell.plays()), (1, 2));
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_repeating_bell_that_lost_its_server_rings_on_again_once_its_sound_came_to_its_end() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (bell, silenced) = counted();
                bell.ring(SHORT, true, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(&context, "the bell plays", || bell.sounded.get());
                let first = playing(&bell);
                lost(&part(&bell, super::SPEAKERS));
                until(&context, "the bell rung on", || {
                    playing(&bell) != first && bell.sounded.get()
                });
                let second = playing(&bell);
                let plays = bell.plays();
                // Its sound came to its end on the new connection: a loss
                // after it is the server going again, not a sink that
                // cannot play.
                until(&context, "the sound played again", || bell.plays() > plays);
                lost(&part(&bell, super::SPEAKERS));
                until(&context, "the bell rung on again", || {
                    playing(&bell) != second && bell.sounded.get()
                });
                assert!(bell.is_ringing());
                assert_eq!(silenced.get(), 0, "it never fell silent");
                bell.stop();
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_sink_that_fails_before_it_played_or_another_part_s_failure_silences_the_bell() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                // The sink's failure where the pipeline never played: a
                // sink that cannot play, no server lost.
                let (bell, silenced) = counted();
                bell.ring(LONG, true, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(&context, "the bell plays", || bell.sounded.get());
                bell.sounded.set(false);
                lost(&part(&bell, super::SPEAKERS));
                until(&context, "the bell silent", || !bell.is_ringing());
                assert_eq!((silenced.get(), bell.plays()), (1, 1));
                // Another part's failure after it played: its volume's.
                let (bell, silenced) = counted();
                bell.ring(LONG, true, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                until(&context, "the bell plays", || bell.sounded.get());
                lost(&part(&bell, "loudness"));
                until(&context, "the bell silent", || !bell.is_ringing());
                assert_eq!((silenced.get(), bell.plays()), (1, 1));
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn every_sound_of_the_engine_is_in_the_bundle() {
        for sound_of in Sound::ALL {
            if let Some(file) = sound_of.file() {
                assert!(sound(file).is_ok(), "{file}");
            }
        }
        assert!(sound(TIMER_SOUND).is_ok());
        assert!(matches!(sound("missing.oga"), Err(Error::Unknown { .. })));
    }

    #[test]
    fn a_bell_rings_into_its_sink_and_stops() {
        // A context of the test's own: libtest runs other tests on other
        // threads, and the bell watches its bus on the thread's context.
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                atomos_gstreamer::start();
                let bell = Rc::new(Bell::new(Sink::Silent));
                assert!(!bell.is_ringing());
                assert_eq!(
                    format!("{bell:?}"),
                    "Bell { sink: Silent, ringing: RefCell { value: None }, plays: Cell { value: 0 }, \
                     sounded: Cell { value: false }, reconnected: Cell { value: false }, \
                     looped: Cell { value: false }, .. }"
                );
                bell.ring("beep-beep.oga", true, None)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                assert!(bell.is_ringing());
                bell.stop();
                assert!(!bell.is_ringing());
                assert!(matches!(
                    bell.ring("missing.oga", false, None),
                    Err(Error::Unknown { .. })
                ));
                assert!(!bell.is_ringing());
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(Sink::Speakers.word(), "pulsesink");
    }
}
