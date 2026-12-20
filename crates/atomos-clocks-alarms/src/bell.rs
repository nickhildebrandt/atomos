// SPDX-License-Identifier: GPL-3.0-or-later

//! The bell: the one sound of a person's session that an alarm or a timer
//! rings with (decision 0138), rung once or again and again until it is
//! stopped (GNOME Clocks 51.0's `Utils.Bell`, `src/utils.vala`).
//!
//! The sound's bytes are the Clocks' own, from their GResource (decision
//! 0109); `GStreamer` plays them, started only when something rings:
//! `giostreamsrc` reads them from memory, `oggdemux` and `vorbisdec` decode
//! the Ogg Vorbis they are, and `autoaudiosink` plays them where the
//! session's sound goes -- or `fakesink`, in time and silent, for a test.
//! A bell rung again starts from the beginning; a sound that ends while it
//! is to go on is started again.

use std::cell::{Cell, RefCell};

use atomos_journal::Priority;
use gstreamer::prelude::*;

use crate::journal;

/// The resource path the sounds are under.
const SOUNDS: &str = "/de/ts13/atomos/Clocks/sounds";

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
    /// The session's speakers, as `GStreamer` finds them.
    Speakers,
    /// Nowhere, in time: what a test rings into.
    Silent,
}

impl Sink {
    /// The element's description.
    fn word(self) -> &'static str {
        match self {
            Self::Speakers => "autoaudiosink",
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
}

impl std::fmt::Debug for Bell {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Bell")
            .field("sink", &self.sink)
            .field("ringing", &self.ringing)
            .field("plays", &self.plays)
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
        }
    }

    /// Calls `then` whenever the bell falls silent by itself -- its sound
    /// played to its end, or failed -- in place of what was called before;
    /// not when it is stopped.
    pub fn connect_silenced(&self, then: impl Fn() + 'static) {
        self.silenced.replace(Some(Box::new(then)));
    }

    /// Rings the sound `file` (`toys.oga`), again and again where `repeat`,
    /// after stopping what rang before.
    ///
    /// # Errors
    ///
    /// [`Error`] where `GStreamer`, the sound or its pipeline fails; the bell
    /// is then silent.
    pub fn ring(self: &std::rc::Rc<Self>, file: &str, repeat: bool) -> Result<(), Error> {
        self.stop();
        started()?;
        self.play(&sound(file)?, repeat)
    }

    /// Plays `bytes`, again and again where `repeat`.
    fn play(self: &std::rc::Rc<Self>, bytes: &glib::Bytes, repeat: bool) -> Result<(), Error> {
        let pipeline = pipeline(self.sink, bytes)?;
        let weak = std::rc::Rc::downgrade(self);
        let sound = bytes.clone();
        let bus = pipeline.bus().ok_or(Error::Incomplete { part: "bus" })?;
        // The bell owns the watch; one gone ends it.
        let watch = bus
            .add_watch_local(move |_, message| {
                weak.upgrade().map_or(glib::ControlFlow::Break, |bell| {
                    bell.heard(message, &sound, repeat);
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

    /// What the pipeline's bus said: its end, which plays the sound again
    /// or silences the bell; or its error -- or a sound that would not play
    /// again -- which the journal hears, and which silences it.
    fn heard(
        self: &std::rc::Rc<Self>,
        message: &gstreamer::Message,
        sound: &glib::Bytes,
        repeat: bool,
    ) {
        let played = match message.view() {
            gstreamer::MessageView::Eos(_) if repeat => self.play(sound, true),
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

    /// The bell fell silent by itself: it stops, and says so.
    fn fell_silent(&self) {
        self.stop();
        if let Some(then) = self.silenced.borrow().as_ref() {
            then();
        }
    }
}

/// Starts `GStreamer`: the first call in a process does, every other
/// finds it started.
fn started() -> Result<(), Error> {
    gstreamer::init().map_err(Error::Started)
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

/// The pipeline that plays `bytes` at `sink`.
fn pipeline(sink: Sink, bytes: &glib::Bytes) -> Result<gstreamer::Element, Error> {
    let description = format!(
        "giostreamsrc name=sound ! oggdemux ! vorbisdec ! audioconvert ! audioresample ! {}",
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Instant;

    use atomos_clocks_model::sound::{Sound, TIMER_SOUND};
    use atomos_testkit::timeout::Timeout;
    use gstreamer::prelude::*;

    use super::{Bell, Error, Sink, sound};

    /// The shortest sound of the Clocks, 0.37 s long.
    const SHORT: &str = "crossing-bell.oga";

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
        let bell = Rc::new(Bell::new(Sink::Silent));
        let silenced = Rc::new(Cell::new(0));
        let count = Rc::clone(&silenced);
        bell.connect_silenced(move || count.set(count.get() + 1));
        (bell, silenced)
    }

    /// The name of the pipeline that rings: each one played anew has a
    /// name of its own.
    fn playing(bell: &Bell) -> Option<String> {
        bell.ringing
            .borrow()
            .as_ref()
            .map(|ringing| ringing.pipeline.name().to_string())
    }

    #[test]
    fn a_sound_played_to_its_end_falls_silent_and_says_so_once() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                // Without anything to call, too.
                let alone = Rc::new(Bell::new(Sink::Silent));
                alone
                    .ring(SHORT, false)
                    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
                until(&context, "the sound's end", || !alone.is_ringing());
                let (bell, silenced) = counted();
                bell.ring(SHORT, false)
                    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
                until(&context, "the sound's end", || !bell.is_ringing());
                assert_eq!(silenced.get(), 1);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    }

    #[test]
    fn a_repeating_sound_is_played_again_at_its_end_until_it_is_stopped() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (bell, silenced) = counted();
                bell.ring(SHORT, true)
                    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
                let first = playing(&bell);
                assert!(first.is_some());
                assert_eq!(bell.plays(), 1);
                until(&context, "the sound played again", || {
                    playing(&bell) != first
                });
                assert!(bell.is_ringing());
                assert_eq!(bell.plays(), 2, "its repeat counted");
                bell.stop();
                assert!(!bell.is_ringing());
                assert_eq!(silenced.get(), 0, "stopped is not fallen silent");
            })
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    }

    #[test]
    fn a_sound_that_fails_as_it_plays_silences_the_bell() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (bell, silenced) = counted();
                super::started().unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
                bell.play(&glib::Bytes::from_static(b"no Ogg Vorbis at all"), true)
                    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
                until(&context, "the failure", || !bell.is_ringing());
                assert_eq!(silenced.get(), 1);
                assert_eq!(
                    atomos_journal::said(&Error::Played(glib::Error::new(
                        glib::FileError::Failed,
                        "x"
                    ))),
                    "the bell's sound failed as it played: x"
                );
            })
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
                let bell = Rc::new(Bell::new(Sink::Silent));
                assert!(!bell.is_ringing());
                assert_eq!(
                    format!("{bell:?}"),
                    "Bell { sink: Silent, ringing: RefCell { value: None }, plays: Cell { value: 0 }, .. }"
                );
                bell.ring("beep-beep.oga", true)
                    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
                assert!(bell.is_ringing());
                bell.stop();
                assert!(!bell.is_ringing());
                assert!(matches!(
                    bell.ring("missing.oga", false),
                    Err(Error::Unknown { .. })
                ));
                assert!(!bell.is_ringing());
            })
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(Sink::Speakers.word(), "autoaudiosink");
    }
}
