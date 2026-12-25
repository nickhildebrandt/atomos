// SPDX-License-Identifier: Apache-2.0

//! The timeline of a command: when each step of each of its routes began and
//! how long it took, and every span a part of atomos opened, written as it
//! happens into a file a person or a program reads afterwards (roadmap
//! M15.49).
//!
//! Asked for by its file alone ([`crate::Output::timed_into`]); a command
//! that asks for none writes nothing and spends nothing on it. The file is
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

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tracing::span::Id;
use tracing::{Level, Metadata};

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

/// How a step ended, as the timeline says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// It did its work.
    Ran,
    /// Its result came from the cache.
    Cached,
    /// It failed.
    Failed,
}

impl Outcome {
    fn word(self) -> &'static str {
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
    static THREAD: u64 = NEXT_THREAD.fetch_add(1, Ordering::Relaxed);
}

/// A timeline being written.
pub(crate) struct Timeline {
    file: Mutex<Written>,
    /// Where the command began, which every time is counted from.
    began: Instant,
    /// The process, every event's `pid`.
    process: u32,
    /// The next route's track.
    routes: AtomicU64,
}

/// The file, and how far it is.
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
pub(crate) enum Error {
    /// A write into its file failed: the device full, the file gone.
    #[error("the timeline could not be written on")]
    Unwritten(#[source] std::io::Error),
}

impl Timeline {
    /// A timeline in the file at `path`, made anew -- an earlier one there
    /// replaced -- its times counted from `began`. The array is opened with
    /// its first event: a command that timed nothing leaves the file empty.
    pub(crate) fn create(path: &Path, began: Instant) -> Result<Self, std::io::Error> {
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
    pub(crate) fn track(&self, title: &str) -> (u64, Result<(), Error>) {
        let track = self.routes.fetch_add(1, Ordering::Relaxed);
        let named = self.write(&serde_json::json!({
            "name": "thread_name",
            "ph": "M",
            "pid": self.process,
            "tid": track,
            "args": {"name": title},
        }));
        (track, named)
    }

    /// A step that ended: `name`, of the route `route` on `track`, begun at
    /// `since` and over after `took`.
    pub(crate) fn step(
        &self,
        (route, track): (&str, u64),
        (name, timed): (&str, Timed),
        (since, took): (Instant, Duration),
        outcome: Outcome,
    ) -> Result<(), Error> {
        let mut args = serde_json::json!({"route": route, "outcome": outcome.word()});
        if let Some(module) = timed.module {
            args["module"] = serde_json::Value::from(module);
        }
        self.write(&serde_json::json!({
            "name": name,
            "cat": timed.phase,
            "ph": "X",
            "ts": self.micros(since),
            "dur": micros(took),
            "pid": self.process,
            "tid": track,
            "args": args,
        }))
    }

    /// A whole route, `title` on `track`, from `since` until now.
    pub(crate) fn route(&self, (title, track): (&str, u64), since: Instant) -> Result<(), Error> {
        self.write(&serde_json::json!({
            "name": title,
            "cat": "route",
            "ph": "X",
            "ts": self.micros(since),
            "dur": micros(since.elapsed()),
            "pid": self.process,
            "tid": track,
        }))
    }

    /// A span that closed: `name`, of `target`, opened at `since`, on this
    /// thread's track.
    fn span(&self, (name, target): (&str, &str), since: Instant) -> Result<(), Error> {
        self.write(&serde_json::json!({
            "name": name,
            "cat": "span",
            "ph": "X",
            "ts": self.micros(since),
            "dur": micros(since.elapsed()),
            "pid": self.process,
            "tid": THREAD.with(|track| *track),
            "args": {"target": target},
        }))
    }

    /// `moment` as microseconds since the command began.
    fn micros(&self, moment: Instant) -> u64 {
        micros(moment.saturating_duration_since(self.began))
    }

    /// One event, after a comma where one is before it: what failed, said
    /// once, the first time.
    fn write(&self, event: &serde_json::Value) -> Result<(), Error> {
        let mut written = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if written.broken {
            return Ok(());
        }
        let line = format!("{}{event}", if written.any { ",\n" } else { "[\n" });
        match written.file.write_all(line.as_bytes()) {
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

/// `took` in whole microseconds, the format's unit.
fn micros(took: Duration) -> u64 {
    u64::try_from(took.as_micros()).unwrap_or(u64::MAX)
}

/// The identifier of every span the timeline does not time: a span of
/// another's, a quieter one, or any where no timeline is asked for. Nothing
/// is kept of it, so none is told apart.
pub(crate) const UNTIMED: u64 = 1;

/// The timeline's ear for spans: every span of atomos's own, at the level of
/// information or louder, as an event when it closes -- when the last handle
/// to it goes, however often it was cloned or entered, and not before the
/// last timed span opened within it closed: a span within another holds it
/// open, as a registry of spans holds a parent for its children.
pub(crate) struct Spans {
    output: crate::Output,
    /// Each open span it times, by its identifier: how many handles to it
    /// are held, when it opened, its name and its target -- what its event
    /// says, kept from its metadata, so that nothing need be looked up
    /// again when it closes.
    opened: Mutex<HashMap<u64, Opened>>,
    /// The next timed span's identifier, each its own: counted from above
    /// [`UNTIMED`].
    next: AtomicU64,
}

/// A span heard opening.
struct Opened {
    /// How many handles to it are held: one when it opens, one more for
    /// each clone, one fewer for each that goes.
    handles: usize,
    /// When.
    since: Instant,
    /// Its name.
    name: &'static str,
    /// Its target: the module that opened it.
    target: &'static str,
    /// The timed span it opened within, which it holds open until it
    /// closes itself.
    within: Option<u64>,
}

impl Spans {
    /// The spans of `output`'s timeline.
    pub(crate) fn new(output: crate::Output) -> Self {
        Self {
            output,
            opened: Mutex::new(HashMap::new()),
            next: AtomicU64::new(UNTIMED + 1),
        }
    }

    /// The identifier of a span opening with `metadata` within the span
    /// `within`: one of its own, and the span kept -- holding `within` open,
    /// where the timeline times that one too -- where the timeline times
    /// it; [`UNTIMED`] otherwise.
    pub(crate) fn opened(&self, metadata: &'static Metadata<'static>, within: Option<u64>) -> Id {
        if *metadata.level() > Level::INFO || !metadata.target().starts_with("atomos") {
            return Id::from_u64(UNTIMED);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        let within = within.and_then(|parent| {
            let held = opened.get_mut(&parent)?;
            held.handles += 1;
            Some(parent)
        });
        opened.insert(
            id,
            Opened {
                handles: 1,
                since: Instant::now(),
                name: metadata.name(),
                target: metadata.target(),
                within,
            },
        );
        Id::from_u64(id)
    }

    /// Another handle to the span `id` is held.
    pub(crate) fn cloned(&self, id: &Id) {
        if let Some(opened) = self
            .opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&id.into_u64())
        {
            opened.handles += 1;
        }
    }

    /// A handle to the span `id` went: where it was the last of a span the
    /// timeline times, the span closed, written as an event -- and `true`.
    pub(crate) fn closed(&self, id: &Id) -> bool {
        let mut opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        let Entry::Occupied(mut open) = opened.entry(id.into_u64()) else {
            // A span it does not time: another's, or a quieter one.
            return false;
        };
        open.get_mut().handles -= 1;
        if open.get().handles > 0 {
            return false;
        }
        let closed = open.remove();
        drop(opened);
        self.output
            .timed(|timeline| timeline.span((closed.name, closed.target), closed.since));
        if let Some(within) = closed.within {
            self.closed(&Id::from_u64(within));
        }
        true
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

    use proptest::prelude::{any, prop, proptest};

    use super::Timed;
    use crate::{Ended, Output};

    /// The file's events, read as the format's readers read a file whose
    /// closing bracket was left off: with it added.
    fn events(path: &Path) -> Vec<serde_json::Value> {
        let text = std::fs::read_to_string(path).expect("the timeline");
        assert!(text.starts_with("[\n"), "the JSON Array Format: {text:?}");
        let read: serde_json::Value =
            serde_json::from_str(&format!("{text}\n]")).expect("a JSON array once closed");
        read.as_array().expect("an array").clone()
    }

    /// The complete events of `events`, by name.
    fn complete<'a>(events: &'a [serde_json::Value], name: &str) -> Vec<&'a serde_json::Value> {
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
        let end = |event: &serde_json::Value| {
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
    fn a_span_of_atomos_s_own_is_timed_and_another_s_is_not() {
        // Technique: example, with equivalence classes of a span's target
        // and level. Oracle: the timeline's rule -- atomos's own spans at
        // the level of information or louder.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        let (output, _kept) = Output::kept(false);
        output.timed_into(&path).expect("made");
        tracing::subscriber::with_default(crate::log::Log::new(output.clone()), || {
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

    /// The timeline at `path`, asked for of a display that then listens
    /// to the log, its one subscriber, while `log` runs.
    fn spans_timed(path: &Path, log: impl FnOnce()) {
        let (output, _kept) = Output::kept(false);
        output.timed_into(path).expect("made");
        tracing::subscriber::with_default(crate::log::Log::new(output), log);
    }

    #[test]
    fn a_span_is_written_once_when_the_last_of_its_handles_goes() {
        // Technique: state transition of a span's handles -- opened,
        // cloned, entered twice, one handle gone, the last gone. Oracle:
        // tracing's contract (a span closes when its last handle is
        // dropped) and the format's complete event, one per span.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        spans_timed(&path, || {
            let span = tracing::info_span!(target: "atomos_engine::run", "shared");
            let other = span.clone();
            drop(span.enter());
            drop(other.enter());
            drop(span);
            let text = std::fs::read_to_string(&path).expect("the timeline");
            assert!(
                !text.contains("shared"),
                "written while a handle is held: {text}"
            );
            drop(other);
        });
        let read = events(&path);
        assert_eq!(complete(&read, "shared").len(), 1, "{read:?}");
    }

    #[test]
    fn nested_spans_are_each_written_the_inner_within_the_outer() {
        // Technique: example. Oracle: the format's complete events, the
        // inner one's start and end inside the outer one's.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        spans_timed(&path, || {
            let _outer = tracing::info_span!(target: "atomos_engine::run", "outer").entered();
            drop(tracing::warn_span!(target: "atomos_engine::run", "inner").entered());
        });
        let read = events(&path);
        let (outer, inner) = (complete(&read, "outer"), complete(&read, "inner"));
        assert_eq!((outer.len(), inner.len()), (1, 1), "{read:?}");
        let bounds = |event: &serde_json::Value| {
            let start = event["ts"].as_u64().expect("a start");
            (start, start + event["dur"].as_u64().expect("a duration"))
        };
        let ((outer_start, outer_end), (inner_start, inner_end)) =
            (bounds(outer[0]), bounds(inner[0]));
        assert!(
            inner_start >= outer_start && inner_end <= outer_end,
            "{read:?}"
        );
    }

    #[test]
    fn a_span_is_written_only_after_every_span_opened_within_it() {
        // Technique: state transition -- the outer span's last handle gone
        // while a span opened within it, by the thread's place or named as
        // its parent, is open; then that one gone. Oracle: a registry of
        // spans, which holds a parent for its children (tracing-subscriber,
        // which the timeline was written on), and the format's complete
        // events, the inner one's end inside the outer one's.
        for named in [false, true] {
            let directory = tempfile::tempdir().expect("a directory");
            let path = directory.path().join("timeline.json");
            spans_timed(&path, || {
                let outer = tracing::info_span!(target: "atomos_engine::run", "outer");
                let inner = if named {
                    tracing::info_span!(target: "atomos_engine::run", parent: &outer, "inner")
                } else {
                    let _in = outer.enter();
                    tracing::info_span!(target: "atomos_engine::run", "inner")
                };
                drop(outer);
                let text = std::fs::read_to_string(&path).expect("the timeline");
                assert!(!text.contains("outer"), "written before its inner: {text}");
                drop(inner);
            });
            let read = events(&path);
            let (outer, inner) = (complete(&read, "outer"), complete(&read, "inner"));
            assert_eq!((outer.len(), inner.len()), (1, 1), "{read:?}");
            let end = |event: &serde_json::Value| {
                event["ts"].as_u64().expect("a start") + event["dur"].as_u64().expect("a duration")
            };
            assert!(end(inner[0]) <= end(outer[0]), "{read:?}");
        }
    }

    #[test]
    fn a_span_is_told_apart_only_where_a_timeline_times_it() {
        // Technique: partition -- a timeline or none; a span it times or
        // another. Oracle: the identities tracing hands out, one of its own
        // for each timed span, the one untimed identity for every other.
        let untimed = Some(tracing::span::Id::from_u64(super::UNTIMED));
        let (output, _kept) = Output::kept(false);
        tracing::subscriber::with_default(crate::log::Log::new(output), || {
            let span = tracing::info_span!(target: "atomos_engine::run", "unasked");
            assert_eq!(span.id(), untimed);
            assert_eq!(span.clone().id(), untimed);
        });
        let directory = tempfile::tempdir().expect("a directory");
        spans_timed(&directory.path().join("timeline.json"), || {
            let first = tracing::info_span!(target: "atomos_engine::run", "first");
            let second = tracing::info_span!(target: "atomos_engine::run", "second");
            let quiet = tracing::debug_span!(target: "atomos_engine::run", "quiet");
            // Each timed span the next identity of the timeline's own, counted
            // from above the untimed one.
            let own = |span: &tracing::Span| span.id().map(|id| id.into_u64());
            assert_eq!(own(&first), Some(super::UNTIMED + 1));
            assert_eq!(own(&second), Some(super::UNTIMED + 2));
            assert_eq!(quiet.id(), untimed);
            // A clone of an untimed span is the untimed one still; a root
            // span opened within a timed one is told apart as any other.
            assert_eq!(quiet.clone().id(), untimed);
            let _in = first.enter();
            let root = tracing::info_span!(target: "atomos_engine::run", parent: None, "root");
            assert_eq!(own(&root), Some(super::UNTIMED + 3));
        });
    }

    proptest! {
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
            let ran: Vec<&serde_json::Value> = read
                .iter()
                .filter(|event| event["ph"] == "X" && event["cat"] != "route")
                .collect();
            assert_eq!(ran.len(), steps.len());
            let whole: Vec<_> = read.iter().filter(|event| event["cat"] == "route").collect();
            assert_eq!(whole.len(), 1);
            assert_eq!(&whole[0]["name"], "Build \"quoted\"\\route");
            let end = |event: &serde_json::Value| {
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
