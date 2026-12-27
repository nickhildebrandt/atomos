// SPDX-License-Identifier: Apache-2.0

//! The timeline of a command: when each step of each of its routes began and
//! how long it took, and every span a part of atomos opened, written as it
//! happens into a file a person or a program reads afterwards (roadmap
//! M15.49).
//!
//! Asked for by its file alone ([`crate::Output::timed_into`]); a command
//! that asks for none writes nothing and spends nothing on it. The writer
//! is public, [`Timeline`], so that what is timed outside a command -- a
//! QEMU test's own phases, which the test harness records beside the
//! timelines of the commands it runs -- is written in the one form, by the
//! one writer. The file is
//! the **Trace Event Format** (Google's specification of 2016, which
//! Chromium's tracing, Perfetto and Bazel's `--profile` read and write): its
//! JSON Array Format, an event an object, each a *complete event* (`"ph":
//! "X"`) with its start and its duration in microseconds since the command
//! began. A route is a track of its own -- its `tid`, named by a metadata
//! event (`"ph": "M"`, `thread_name`) after its title -- and spans a track
//! each thread. The array is opened by the first event, so that a command
//! that timed nothing leaves the file empty, and its closing bracket is left
//! off, as the specification allows for exactly this: a command ended by a
//! signal leaves a timeline as readable as one that finished, every event
//! that ended before it in place.
//!
//! What an event says, besides its name and times:
//!
//! - `cat`, the phase of the work it is, as the command named it
//!   ([`Timed`]): what a reader sums by;
//! - in `args`, the `route` it is a step of, the `outcome` -- `ran`,
//!   `cached` or `failed` -- and, for a step of a build's plan, the `module`
//!   that does it.
//!
//! Beside them, two kinds of event the format has for what is no span of
//! work: a *counter event* (`"ph": "C"`, [`Timeline::counter`]), a series of
//! whole numbers at a moment -- which the format's viewers draw as a graph,
//! one for each name, a line for each of its values -- and a *metadata
//! event* (`"ph": "M"`, [`Timeline::described`]) that says a fact of the
//! whole timeline, a name with its values, which a viewer that does not know
//! the name passes over.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use tracing::span::{Attributes, Id};
use tracing::{Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// The environment variable that names the file a command writes its
/// timeline into (the manual's "How atomos speaks", "The timeline"): read by `atomos`, set by
/// whatever asks it for one -- `cargo xtask bench`, the test harness.
pub const VARIABLE: &str = "ATOMOS_TIMINGS";

/// What a step is, for the timeline: the phase of a command's work it
/// belongs to, and for a step of a build's plan the module that does it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timed {
    /// The phase, lower-case words joined by hyphens: `fetch`, `step`,
    /// `asked-inside`.
    pub phase: &'static str,
    /// The module that does it, where a module does.
    pub module: Option<&'static str>,
}

impl Timed {
    /// A step of no phase named: what [`crate::Route::add`] adds.
    pub const OTHER: Self = Self::phase("other");

    /// A step of `phase`, which no module does.
    #[must_use]
    pub const fn phase(phase: &'static str) -> Self {
        Self {
            phase,
            module: None,
        }
    }
}

/// A value a metadata event says ([`Timeline::described`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Described<'a> {
    /// A text, written as a JSON string.
    Text(&'a str),
    /// A whole number.
    Count(u64),
}

/// How a step ended, as the timeline says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It did its work.
    Ran,
    /// Its result came from the cache.
    Cached,
    /// It failed.
    Failed,
}

impl Outcome {
    /// The word the timeline writes for it: the route says the same word into
    /// the build record, so the two never name one ending twice.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Ran => "ran",
            Self::Cached => "cached",
            Self::Failed => "failed",
        }
    }
}

/// The track the spans of the next thread that opens one are drawn on: a
/// route's tracks are counted from one, and the threads' from far above
/// them, so that the two never meet.
static NEXT_THREAD: AtomicU64 = AtomicU64::new(1 << 32);

std::thread_local! {
    /// The track of this thread's spans, taken when it opens its first.
    // Ordering: Relaxed -- a sequence that only makes the threads' track numbers
    // unique; nothing else is published through it.
    static THREAD: u64 = NEXT_THREAD.fetch_add(1, Ordering::Relaxed);
}

/// A timeline being written.
#[derive(Debug)]
pub struct Timeline {
    file: Mutex<Written>,
    /// Where the command began, which every time is counted from.
    began: Instant,
    /// The process, every event's `pid`.
    process: u32,
    /// The next route's track.
    routes: AtomicU64,
}

/// The file, and how far it is.
#[derive(Debug)]
struct Written {
    file: std::fs::File,
    /// Whether an event is in it yet: the first opens the array, and every
    /// later one follows a comma.
    any: bool,
    /// Whether it could no longer be written: once that happened nothing
    /// more is tried, so that it is said once.
    broken: bool,
}

/// Why the timeline could not be written on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A write into its file failed: the device full, the file gone.
    #[error("the timeline could not be written on")]
    Unwritten(#[source] std::io::Error),
}

impl Timeline {
    /// A timeline in the file at `path`, made anew -- an earlier one there
    /// replaced -- its times counted from `began`. The array is opened with
    /// its first event: a command that timed nothing leaves the file empty.
    ///
    /// # Errors
    ///
    /// The file cannot be made.
    pub fn create(path: &Path, began: Instant) -> Result<Self, std::io::Error> {
        let file = std::fs::File::create(path)?;
        Ok(Self {
            file: Mutex::new(Written {
                file,
                any: false,
                broken: false,
            }),
            began,
            process: std::process::id(),
            routes: AtomicU64::new(1),
        })
    }

    /// A new route's track, named after its `title`: its number, and
    /// whether the name could be written.
    pub fn track(&self, title: &str) -> (u64, Result<(), Error>) {
        // Ordering: Relaxed -- a sequence that only makes route track numbers unique;
        // nothing else is published through it, the file being behind its mutex.
        let track = self.routes.fetch_add(1, Ordering::Relaxed);
        let named = self.write(&Event {
            args: Some(Args::Name { name: title }),
            cat: None,
            dur: None,
            name: "thread_name",
            ph: "M",
            pid: self.process,
            tid: Some(track),
            ts: None,
        });
        (track, named)
    }

    /// A step that ended: `name`, of the route `route` on `track`, begun at
    /// `since` and over after `took`.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`], the first time a write fails; nothing is
    /// tried after it.
    pub fn step(
        &self,
        (route, track): (&str, u64),
        (name, timed): (&str, Timed),
        (since, took): (Instant, Duration),
        outcome: Outcome,
    ) -> Result<(), Error> {
        self.write(&Event {
            args: Some(Args::Step {
                module: timed.module,
                outcome: outcome.word(),
                route,
            }),
            cat: Some(timed.phase),
            dur: Some(micros(took)),
            name,
            ph: "X",
            pid: self.process,
            tid: Some(track),
            ts: Some(self.micros(since)),
        })
    }

    /// A whole route, `title` on `track`, from `since` until now.
    ///
    /// # Errors
    ///
    /// As [`Self::step`].
    pub fn route(&self, (title, track): (&str, u64), since: Instant) -> Result<(), Error> {
        self.write(&Event {
            args: None,
            cat: Some("route"),
            dur: Some(micros(since.elapsed())),
            name: title,
            ph: "X",
            pid: self.process,
            tid: Some(track),
            ts: Some(self.micros(since)),
        })
    }

    /// A counter event: the whole numbers `values`, each by its name, of the
    /// series `name` at the moment `at` -- in the order given, which is the
    /// order a viewer draws them in.
    ///
    /// # Errors
    ///
    /// As [`Self::step`].
    pub fn counter(&self, name: &str, at: Instant, values: &[(&str, u64)]) -> Result<(), Error> {
        self.write(&Event {
            args: Some(Args::Counted(Values(values))),
            cat: None,
            dur: None,
            name,
            ph: "C",
            pid: self.process,
            tid: None,
            ts: Some(self.micros(at)),
        })
    }

    /// A metadata event of the name `name`: a fact of the whole timeline,
    /// its `values` each by its name, in the order given.
    ///
    /// # Errors
    ///
    /// As [`Self::step`].
    pub fn described(&self, name: &str, values: &[(&str, Described<'_>)]) -> Result<(), Error> {
        self.write(&Event {
            args: Some(Args::Described(Values(values))),
            cat: None,
            dur: None,
            name,
            ph: "M",
            pid: self.process,
            tid: None,
            ts: None,
        })
    }

    /// A span that closed: `name`, of `target`, opened at `since`, on this
    /// thread's track.
    fn span(&self, (name, target): (&str, &str), since: Instant) -> Result<(), Error> {
        self.write(&Event {
            args: Some(Args::Span { target }),
            cat: Some("span"),
            dur: Some(micros(since.elapsed())),
            name,
            ph: "X",
            pid: self.process,
            tid: Some(THREAD.with(|track| *track)),
            ts: Some(self.micros(since)),
        })
    }

    /// `moment` as microseconds since the command began.
    fn micros(&self, moment: Instant) -> u64 {
        micros(moment.saturating_duration_since(self.began))
    }

    /// One event, after a comma where one is before it: what failed, said
    /// once, the first time. Nothing is written, and the event not even
    /// made text, once a write has failed.
    fn write<E: Serialize>(&self, event: &E) -> Result<(), Error> {
        let mut written = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if written.broken {
            return Ok(());
        }
        let mut line = Vec::with_capacity(160);
        line.extend_from_slice(if written.any { b",\n" } else { b"[\n" });
        // An event of strings and integers alone, which JSON writes always.
        if let Err(error) = atomos_json::to_writer(&mut line, event) {
            return Err(Error::Unwritten(std::io::Error::from(error)));
        }
        match written.file.write_all(&line) {
            Ok(()) => {
                written.any = true;
                Ok(())
            }
            Err(error) => {
                written.broken = true;
                Err(Error::Unwritten(error))
            }
        }
    }
}

/// One event of the Trace Event Format: a complete event (`"ph": "X"`), a
/// counter event (`"ph": "C"`) or a metadata event (`"ph": "M"`), a track's
/// name or a fact of the whole timeline. Its members are declared in their names'
/// order, the order a JSON object's members were written in when an event
/// was a map, so that the bytes are the same; a member an event has none
/// of is left out.
#[derive(Serialize)]
struct Event<'a> {
    /// What the event says beside its name and times.
    #[serde(skip_serializing_if = "Option::is_none")]
    args: Option<Args<'a>>,
    /// The phase of the work, what a reader sums by.
    #[serde(skip_serializing_if = "Option::is_none")]
    cat: Option<&'a str>,
    /// How long it took, in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    dur: Option<u64>,
    /// Its name.
    name: &'a str,
    /// Its kind: `X` complete, `C` a counter, `M` metadata.
    ph: &'static str,
    /// The command's process.
    pid: u32,
    /// Its track: none for a counter or a fact of the whole timeline.
    #[serde(skip_serializing_if = "Option::is_none")]
    tid: Option<u64>,
    /// When it began, in microseconds since the command began.
    #[serde(skip_serializing_if = "Option::is_none")]
    ts: Option<u64>,
}

/// An event's `args`, each kind's members in their names' order.
#[derive(Serialize)]
#[serde(untagged)]
enum Args<'a> {
    /// A track's name.
    Name {
        /// The route's title.
        name: &'a str,
    },
    /// A step's route and outcome, and the module that does it.
    Step {
        /// The module, where one does it.
        #[serde(skip_serializing_if = "Option::is_none")]
        module: Option<&'a str>,
        /// `ran`, `cached` or `failed`.
        outcome: &'a str,
        /// The route it is a step of.
        route: &'a str,
    },
    /// A span's target, the module that opened it.
    Span {
        /// The target.
        target: &'a str,
    },
    /// A counter's whole numbers, each by its name.
    Counted(Values<'a, u64>),
    /// A fact's values, each by its name.
    Described(Values<'a, Described<'a>>),
}

/// The values of a counter or of a fact, each by its name: written as one
/// JSON object whose members keep the order given -- the order a viewer
/// draws a counter's lines in -- which a map of names, sorted, would not.
struct Values<'a, V>(&'a [(&'a str, V)]);

impl<V: Serialize> Serialize for Values<'_, V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().map(|(name, value)| (name, value)))
    }
}

/// `took` in whole microseconds, the format's unit.
fn micros(took: Duration) -> u64 {
    u64::try_from(took.as_micros()).unwrap_or(u64::MAX)
}

/// The timeline's ear for spans: every span of atomos's own, at the level of
/// information or louder, as an event when it closes.
pub(crate) struct Spans {
    output: crate::Output,
    /// Each open span it hears, by its identifier: when it opened, its name
    /// and its target -- what its event says, kept from its metadata, so
    /// that nothing need be looked up again when it closes.
    opened: Mutex<HashMap<Id, Opened>>,
}

/// A span heard opening.
struct Opened {
    /// When.
    since: Instant,
    /// Its name.
    name: &'static str,
    /// Its target: the module that opened it.
    target: &'static str,
}

impl Spans {
    /// The spans of `output`'s timeline.
    pub(crate) fn new(output: crate::Output) -> Self {
        Self {
            output,
            opened: Mutex::new(HashMap::new()),
        }
    }
}

impl<S: Subscriber> Layer<S> for Spans {
    fn on_new_span(&self, attributes: &Attributes<'_>, id: &Id, _: Context<'_, S>) {
        let metadata = attributes.metadata();
        if *metadata.level() > Level::INFO || !metadata.target().starts_with("atomos") {
            return;
        }
        let opened = Opened {
            since: Instant::now(),
            name: metadata.name(),
            target: metadata.target(),
        };
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), opened);
    }

    fn on_close(&self, id: Id, _: Context<'_, S>) {
        let opened = self
            .opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        // None for a span it does not time: another's, or a quieter one.
        if let Some(opened) = opened {
            self.output
                .timed(|timeline| timeline.span((opened.name, opened.target), opened.since));
        }
    }
}

#[cfg(test)]
mod tests {
    //! The timeline held to the Trace Event Format (Google, 2016): every
    //! event a JSON object of the array, a complete event's start and
    //! duration in microseconds, a route a track named by a metadata event,
    //! and the array readable without its closing bracket (roadmap M15.49).

    use std::path::Path;
    use std::sync::PoisonError;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use proptest::prelude::{any, prop, proptest};
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::{Outcome, Timed, Timeline};
    use crate::{Ended, Output};

    /// The file's events, read as the format's readers read a file whose
    /// closing bracket was left off: with it added.
    fn events(path: &Path) -> Vec<atomos_json::Value> {
        let text = std::fs::read_to_string(path).expect("the timeline");
        assert!(text.starts_with("[\n"), "the JSON Array Format: {text:?}");
        let read: atomos_json::Value =
            atomos_json::from_str(&format!("{text}\n]")).expect("a JSON array once closed");
        read.as_array().expect("an array").clone()
    }

    /// The complete events of `events`, by name.
    fn complete<'a>(events: &'a [atomos_json::Value], name: &str) -> Vec<&'a atomos_json::Value> {
        events
            .iter()
            .filter(|event| event["ph"] == "X" && event["name"] == name)
            .collect()
    }

    #[test]
    fn a_route_s_steps_are_complete_events_on_the_route_s_own_track() {
        // Technique: example. Oracle: the format's complete event ("ph":
        // "X", ts and dur in microseconds, pid and tid) and its metadata
        // event naming a track (thread_name).
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        let (output, _kept) = Output::kept(false);
        output.timed_into(&path).expect("made");
        let route = output.route("Build gw01");
        let fetch = route.add_timed("Read package indexes", Timed::phase("fetch"));
        let step = route.add_timed(
            "Install packages: nftables",
            Timed {
                phase: "step",
                module: Some("firewall"),
            },
        );
        let other = route.add("Collect the cache");
        route.plan();
        route.begin(fetch);
        #[expect(
            clippy::disallowed_methods,
            reason = "the phase lasts a span the clock reads, so its event's dur is more than none: the case's subject"
        )]
        std::thread::sleep(std::time::Duration::from_millis(5));
        route.end(fetch, Ended::Done);
        route.begin(step);
        route.end(step, Ended::Cached);
        route.begin(other);
        route.fail(other);
        drop(route);
        let read = events(&path);

        let named: Vec<_> = read.iter().filter(|event| event["ph"] == "M").collect();
        assert_eq!(named.len(), 1, "{read:?}");
        assert_eq!(named[0]["name"], "thread_name");
        assert_eq!(named[0]["args"]["name"], "Build gw01");
        let track = &named[0]["tid"];
        let fetched = complete(&read, "Read package indexes");
        assert_eq!(fetched.len(), 1, "{read:?}");
        assert_eq!(fetched[0]["cat"], "fetch");
        assert_eq!(fetched[0]["tid"], *track);
        assert_eq!(fetched[0]["pid"], std::process::id());
        assert_eq!(fetched[0]["args"]["outcome"], "ran");
        assert_eq!(fetched[0]["args"]["route"], "Build gw01");
        assert!(fetched[0]["args"].get("module").is_none(), "{read:?}");
        assert!(
            fetched[0]["dur"].as_u64().expect("whole microseconds") >= 5_000,
            "slept five milliseconds: {read:?}"
        );
        let installed = complete(&read, "Install packages: nftables");
        assert_eq!(installed[0]["cat"], "step");
        assert_eq!(installed[0]["args"]["module"], "firewall");
        assert_eq!(installed[0]["args"]["outcome"], "cached");
        let collected = complete(&read, "Collect the cache");
        assert_eq!(collected[0]["cat"], "other");
        assert_eq!(collected[0]["args"]["outcome"], "failed");
        let whole = complete(&read, "Build gw01");
        assert_eq!(
            whole.len(),
            1,
            "the route itself, when it is done: {read:?}"
        );
        assert_eq!(whole[0]["cat"], "route");
        let end = |event: &atomos_json::Value| {
            event["ts"].as_u64().expect("ts") + event["dur"].as_u64().expect("dur")
        };
        for step in fetched.iter().chain(&installed).chain(&collected) {
            assert!(
                step["ts"].as_u64() >= whole[0]["ts"].as_u64() && end(step) <= end(whole[0]),
                "every step within its route: {read:?}"
            );
        }
        assert!(
            fetched[0]["ts"].as_u64() < installed[0]["ts"].as_u64(),
            "in the order they ran: {read:?}"
        );
    }

    #[test]
    fn two_routes_are_two_tracks_and_nothing_is_written_without_a_file() {
        // Technique: example. Oracle: the format's tid, one per track, and
        // `cat` the phase a route of one phase gives its steps.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        let (output, _kept) = Output::kept(false);
        output.timed_into(&path).expect("made");
        output
            .timed_into(&directory.path().join("second.json"))
            .expect("a second file asked for is not made, and no error");
        assert!(!directory.path().join("second.json").exists());
        let route = output.route("Build gw01");
        route
            .step("Derive build plan", || Ok::<_, ()>(()))
            .expect("ran");
        drop(route);
        let route = output.route_timed("Disturb kiosk01", Timed::phase("disturb"));
        route
            .step("Pull every cable out and plug it back", || Ok::<_, ()>(()))
            .expect("ran");
        drop(route);
        let read = events(&path);
        assert_eq!(complete(&read, "Derive build plan")[0]["cat"], "other");
        assert_eq!(
            complete(&read, "Pull every cable out and plug it back")[0]["cat"],
            "disturb",
            "a step of a route of one phase is of it"
        );
        let tracks: Vec<_> = read
            .iter()
            .filter(|event| event["ph"] == "M")
            .map(|event| event["tid"].clone())
            .collect();
        assert_eq!(tracks.len(), 2);
        assert_ne!(tracks[0], tracks[1]);

        let (untimed, _kept) = Output::kept(false);
        let route = untimed.route("Build gw01");
        route
            .step("Derive build plan", || Ok::<_, ()>(()))
            .expect("ran");
        drop(route);
        assert_eq!(
            std::fs::read_dir(directory.path()).expect("listed").count(),
            1,
            "a command that asked for no timeline writes none"
        );
    }

    #[test]
    fn a_timeline_that_cannot_be_made_or_written_is_said() {
        // Technique: fault injection. Oracle: §6a, nothing silent -- a
        // file that cannot be made is the caller's error, and one that
        // stops taking writes (the full device, ENOSPC) is said once.
        let (output, kept) = Output::kept(false);
        assert!(
            output
                .timed_into(Path::new("/nonexistent/atomos/timeline.json"))
                .is_err()
        );
        let (output, kept_too) = Output::kept(false);
        drop(kept);
        output
            .timed_into(Path::new("/dev/full"))
            .expect("the full device opens, and refuses what is written to it");
        let route = output.route("Build gw01");
        route
            .step("Derive build plan", || Ok::<_, ()>(()))
            .expect("ran");
        route
            .step("Collect the cache", || Ok::<_, ()>(()))
            .expect("ran");
        drop(route);
        let said = String::from_utf8(
            kept_too
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
        .expect("text");
        assert_eq!(
            said.matches("the timeline could not be written on").count(),
            1,
            "said once, the first time: {said}"
        );
    }

    #[test]
    fn each_event_is_written_byte_for_byte_its_members_in_their_names_order() {
        // Technique: example. Oracle: the bytes the map-built events wrote
        // before an event was a struct (review jsonadopt, finding 8): the
        // members in their names' order, an absent one left out.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        let began = Instant::now();
        let timeline = Timeline::create(&path, began).expect("made");
        let (track, named) = timeline.track("Build \"gw01\"");
        named.expect("written");
        // Whatever the step took, written in whole microseconds.
        let took = began.elapsed();
        let dur = super::micros(took);
        for (module, outcome) in [
            (Some("atomos_cache"), Outcome::Cached),
            (None, Outcome::Ran),
        ] {
            let timed = Timed {
                phase: "build",
                module,
            };
            timeline
                .step(
                    ("Build gw01", track),
                    ("Pack", timed),
                    (began, took),
                    outcome,
                )
                .expect("written");
        }
        let pid = std::process::id();
        let text = std::fs::read_to_string(&path).expect("the timeline");
        assert_eq!(
            text,
            format!(
                "[\n{{\"args\":{{\"name\":\"Build \\\"gw01\\\"\"}},\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":{pid},\"tid\":{track}}}\
                 ,\n{{\"args\":{{\"module\":\"atomos_cache\",\"outcome\":\"cached\",\"route\":\"Build gw01\"}},\"cat\":\"build\",\"dur\":{dur},\"name\":\"Pack\",\"ph\":\"X\",\"pid\":{pid},\"tid\":{track},\"ts\":0}}\
                 ,\n{{\"args\":{{\"outcome\":\"ran\",\"route\":\"Build gw01\"}},\"cat\":\"build\",\"dur\":{dur},\"name\":\"Pack\",\"ph\":\"X\",\"pid\":{pid},\"tid\":{track},\"ts\":0}}"
            )
        );
    }

    #[test]
    fn an_event_that_cannot_be_made_text_is_said_and_nothing_written() {
        // Technique: fault injection, with an event whose own Serialize
        // fails. Oracle: §6a, nothing silent -- the event is said as
        // unwritten, and no half of it reaches the file.
        struct Refused;
        impl serde::Serialize for Refused {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("no event"))
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        let timeline = Timeline::create(&path, Instant::now()).expect("made");
        assert!(matches!(
            timeline.write(&Refused),
            Err(super::Error::Unwritten(_))
        ));
        assert_eq!(std::fs::read(&path).expect("the timeline"), b"");
    }

    #[test]
    fn a_broken_timeline_does_not_make_an_event_text() {
        // Technique: fault injection, with a counting event. Oracle: the
        // review's finding 8 -- once a write failed, nothing more is tried,
        // and an event is not even written into text to be thrown away.
        struct Counted<'a>(&'a AtomicUsize);
        impl serde::Serialize for Counted<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                // Ordering: Relaxed -- one thread counts and reads; it orders nothing else.
                self.0.fetch_add(1, Ordering::Relaxed);
                serializer.serialize_unit()
            }
        }
        let timeline = Timeline::create(Path::new("/dev/full"), Instant::now())
            .expect("the full device opens");
        let made = AtomicUsize::new(0);
        assert!(
            timeline.write(&Counted(&made)).is_err(),
            "the full device refuses the first event"
        );
        // Ordering: Relaxed -- one thread counts and reads; it orders nothing else.
        assert_eq!(made.load(Ordering::Relaxed), 1);
        for _ in 0..3 {
            timeline.write(&Counted(&made)).expect("nothing tried");
        }
        // Ordering: Relaxed -- one thread counts and reads; it orders nothing else.
        assert_eq!(
            made.load(Ordering::Relaxed),
            1,
            "an event after the failure is never made text"
        );
    }

    #[test]
    fn a_span_of_atomos_s_own_is_timed_and_another_s_is_not() {
        // Technique: example, with equivalence classes of a span's target
        // and level. Oracle: the timeline's rule -- atomos's own spans at
        // the level of information or louder.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        let (output, _kept) = Output::kept(false);
        output.timed_into(&path).expect("made");
        let subscriber = tracing_subscriber::registry().with(super::Spans::new(output.clone()));
        tracing::subscriber::with_default(subscriber, || {
            drop(tracing::info_span!(target: "atomos_engine::run", "resolve").entered());
            drop(tracing::debug_span!(target: "atomos_engine::run", "quiet").entered());
            drop(tracing::info_span!(target: "ureq::unit", "foreign").entered());
        });
        let read = events(&path);
        let resolved = complete(&read, "resolve");
        assert_eq!(resolved.len(), 1, "{read:?}");
        assert_eq!(resolved[0]["cat"], "span");
        assert_eq!(resolved[0]["args"]["target"], "atomos_engine::run");
        assert!(complete(&read, "quiet").is_empty() && complete(&read, "foreign").is_empty());
    }

    #[test]
    fn a_counter_and_a_fact_are_the_format_s_counter_and_metadata_events() {
        // Technique: partition. Oracle: the format's counter event ("ph":
        // "C", its values in args, ts in microseconds, no tid) and its
        // metadata event ("ph": "M", its values in args), each read back by
        // `atomos_json` as it was given -- a name holding a quote or a
        // backslash escaped as JSON requires -- and its values written in the
        // order given, beside a step of a route.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        let began = std::time::Instant::now();
        // The counter's moment, its subject: what its ts says.
        let at = 2_500_000;
        let timeline = super::Timeline::create(&path, began).expect("made");
        let (track, named) = timeline.track("a test");
        named.expect("named");
        timeline
            .described(
                "record",
                &[
                    ("host", super::Described::Text("build\"21")),
                    ("processors", super::Described::Count(64)),
                ],
            )
            .expect("written");
        timeline
            .counter(
                "the host's \\tasks\" waiting",
                began + std::time::Duration::from_micros(at),
                &[("processors", 7), ("disks", 0)],
            )
            .expect("written");
        timeline
            .counter("nothing", began, &[])
            .expect("a counter of no values");
        timeline
            .step(
                ("a test", track),
                ("start 1 of gw01", Timed::phase("start")),
                (began, std::time::Duration::ZERO),
                super::Outcome::Ran,
            )
            .expect("written");
        let read = events(&path);
        assert_eq!(read.len(), 5, "{read:?}");
        assert_eq!(
            read[1],
            atomos_json::json!({
                "args": {"host": "build\"21", "processors": 64},
                "name": "record",
                "ph": "M",
                "pid": std::process::id(),
            })
        );
        assert_eq!(
            read[2],
            atomos_json::json!({
                "args": {"processors": 7, "disks": 0},
                "name": "the host's \\tasks\" waiting",
                "ph": "C",
                "pid": std::process::id(),
                "ts": at,
            })
        );
        assert_eq!(read[3]["args"], atomos_json::json!({}));
        assert_eq!(read[4]["ph"], "X");
        let text = std::fs::read_to_string(&path).expect("the timeline");
        assert!(
            text.contains(r#""args":{"processors":7,"disks":0}"#),
            "the order given: {text}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property-based, over steps of any name -- quotes,
        /// backslashes, control characters, any script -- and any way they
        /// end. Oracle: JSON's grammar (the file parses, closed), every
        /// name read back as it was given, and the format's timing: each
        /// step inside its route, and no step before the one that began
        /// before it.
        #[test]
        fn any_route_is_a_readable_timeline_of_its_steps_in_order(
            steps in prop::collection::vec((any::<String>(), 0_u8..3), 1..12),
        ) {
            let directory = tempfile::tempdir().expect("a directory");
            let path = directory.path().join("timeline.json");
            let (output, _kept) = Output::kept(false);
            output.timed_into(&path).expect("made");
            let route = output.route("Build \"quoted\"\\route");
            let placed: Vec<usize> = steps.iter().map(|(name, _)| route.add(name.as_str())).collect();
            route.plan();
            for (index, (_, how)) in placed.iter().zip(&steps) {
                route.begin(*index);
                match how {
                    0 => route.end(*index, Ended::Done),
                    1 => route.end(*index, Ended::Cached),
                    _ => route.fail(*index),
                }
            }
            drop(route);
            let read = events(&path);
            let ran: Vec<&atomos_json::Value> = read
                .iter()
                .filter(|event| event["ph"] == "X" && event["cat"] != "route")
                .collect();
            assert_eq!(ran.len(), steps.len());
            let whole: Vec<_> = read.iter().filter(|event| event["cat"] == "route").collect();
            assert_eq!(whole.len(), 1);
            assert_eq!(&whole[0]["name"], "Build \"quoted\"\\route");
            let end = |event: &atomos_json::Value| {
                event["ts"].as_u64().expect("ts") + event["dur"].as_u64().expect("dur")
            };
            let mut before = 0;
            for (event, (name, how)) in ran.iter().zip(&steps) {
                assert_eq!(event["name"].as_str(), Some(name.as_str()));
                assert_eq!(
                    event["args"]["outcome"].as_str(),
                    Some(["ran", "cached", "failed"][usize::from(*how)])
                );
                let began = event["ts"].as_u64().expect("ts");
                assert!(began >= before && end(event) <= end(whole[0]));
                before = began;
            }
        }
    }
}
