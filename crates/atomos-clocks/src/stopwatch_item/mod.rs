// SPDX-License-Identifier: GPL-3.0-or-later

//! A stopwatch as the window shows it (GNOME Clocks 51.0's
//! `Stopwatch.Face` state, `src/stopwatch-face.vala`, whose state machine is
//! the model's [`Stopwatch`]): its name, its time as hours, minutes, seconds
//! and the tenth, whether it runs or is paused, and its laps, the newest
//! first.
//!
//! Upstream had one stopwatch, its state in its face. Here a person keeps
//! several (the owner, 2026-12-20), each an item the overview's row and the
//! stopwatch's page show alike; each says when it changed, so that the
//! stopwatches are kept across a restart (decision 0138). The time counted
//! is the model's by the time since boot, which goes on while the machine
//! sleeps (F7); a row or a page that shows a running stopwatch redraws it
//! on its frames ([`StopwatchItem::redraw`]), and nothing redraws it
//! otherwise.

mod imp;

use std::time::Duration;

use atomos_clocks_model::alarm::new_id;
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::stopwatch::{self, Lap, Named, State, Stopwatch};
use atomos_clocks_model::text::Text;
use atomos_palette::Accent;
use gio::prelude::*;
use glib::subclass::prelude::*;

use crate::clock::Clock;
use crate::lap_item::LapItem;
use crate::messages;

/// A stopwatch's reset, which [`StopwatchItem::restore`] undoes: the
/// stopwatch as it was, and the run the reset began.
#[derive(Debug, Clone)]
pub struct Reset {
    /// The stopwatch before the reset.
    before: Stopwatch,
    /// The item's count of runs the reset left.
    run: u64,
}

glib::wrapper! {
    /// A stopwatch as the window shows it.
    pub struct StopwatchItem(ObjectSubclass<imp::StopwatchItem>);
}

impl StopwatchItem {
    /// A new stopwatch, at zero and unnamed, counting by `clock`.
    #[must_use]
    pub fn new(clock: &Clock) -> Self {
        Self::of(new_id(), String::new(), None, Stopwatch::new(), clock)
    }

    /// The stopwatch a person kept, counted on from `now`, by `clock`.
    #[must_use]
    pub fn restored(named: &Named, now: &Moment, clock: &Clock) -> Self {
        Self::of(
            named.id.clone(),
            named.name.clone(),
            named.colour,
            Stopwatch::restored(&named.kept, now),
            clock,
        )
    }

    /// The item of a stopwatch, its identifier, name and colour.
    fn of(
        id: String,
        name: String,
        colour: Option<Accent>,
        stopwatch: Stopwatch,
        clock: &Clock,
    ) -> Self {
        let item: Self = glib::Object::builder().property("clock", clock).build();
        let imp = item.imp();
        imp.identifier.replace(id);
        imp.name.replace(name);
        imp.colour
            .replace(colour.map_or_default(|colour| colour.word().to_owned()));
        let laps = item.laps_store();
        for lap in stopwatch.laps() {
            laps.insert(0, &LapItem::new(lap));
        }
        imp.stopwatch.replace(stopwatch);
        item.mark_laps();
        item.retitle();
        item.restate();
        item
    }

    /// The stopwatch as it is kept, its identifier and name with it, read
    /// at `now`.
    #[must_use]
    pub fn named(&self, now: &Moment) -> Named {
        Named {
            id: self.identifier(),
            name: self.name(),
            colour: Accent::of_word(&self.colour()),
            kept: self.imp().stopwatch.borrow().kept(now),
        }
    }

    /// Where it is.
    #[must_use]
    pub fn state(&self) -> State {
        self.imp().stopwatch.borrow().state()
    }

    /// The time it counted, by the clock; none where the kernel would not
    /// say the time since boot ([`Clock::boot`]).
    #[must_use]
    pub fn elapsed(&self) -> Option<Duration> {
        let now = self.now()?;
        Some(self.imp().stopwatch.borrow().elapsed(now))
    }

    /// The nanosecond since boot its count would have been nought, by the
    /// clock: what the shell counts up from while it runs (decision 0262),
    /// before the boot's start where the count was begun in an earlier
    /// one; none where the kernel would not say the time since boot.
    #[must_use]
    pub fn counted_from(&self) -> Option<i64> {
        let now = self.now()?;
        let elapsed = self.imp().stopwatch.borrow().elapsed(now);
        let nanoseconds = |span: Duration| i64::try_from(span.as_nanos()).unwrap_or(i64::MAX);
        Some(nanoseconds(now).saturating_sub(nanoseconds(elapsed)))
    }

    /// Its laps, the oldest first.
    #[must_use]
    pub fn laps(&self) -> Vec<Lap> {
        self.imp().stopwatch.borrow().laps().to_vec()
    }

    /// The laps' items, the newest first.
    #[must_use]
    pub fn laps_store(&self) -> &gio::ListStore {
        self.imp().laps.get_or_init(gio::ListStore::new::<LapItem>)
    }

    /// The laps' items, the newest first.
    #[must_use]
    pub fn lap_items(&self) -> Vec<LapItem> {
        self.laps_store().iter::<LapItem>().flatten().collect()
    }

    /// The time since boot, by the clock; none where the kernel would not
    /// say it ([`Clock::boot`]).
    fn now(&self) -> Option<Duration> {
        self.clock().boot()
    }

    /// Start, Pause or Resume.
    pub fn primary(&self) {
        let Some(now) = self.now() else { return };
        {
            let mut stopwatch = self.imp().stopwatch.borrow_mut();
            match stopwatch.state() {
                State::Reset => {
                    stopwatch.start(now);
                    self.imp().runs.set(self.imp().runs.get().wrapping_add(1));
                }
                State::Stopped => stopwatch.start(now),
                State::Running => stopwatch.stop(now),
            }
        }
        self.changed();
    }

    /// Pauses it where it runs; whether it ran.
    #[must_use]
    pub fn pause(&self) -> bool {
        let running = self.state() == State::Running;
        if running {
            self.primary();
        }
        running
    }

    /// Starts it again where it is paused: a live item's Start in the
    /// shell (decision 0262).
    pub fn resume(&self) {
        if self.state() == State::Stopped {
            self.primary();
        }
    }

    /// Back to zero where it is paused: a live item's Reset in the shell
    /// (decision 0262).
    pub fn clear(&self) {
        if self.state() == State::Stopped {
            self.zero();
        }
    }

    /// Lap while it runs, Reset while it is paused.
    pub fn secondary(&self) {
        match self.state() {
            State::Running => self.lap(),
            State::Stopped => self.zero(),
            State::Reset => {}
        }
    }

    /// Takes a lap, while it runs and fewer than the model's limit are
    /// taken.
    pub fn lap(&self) {
        let Some(now) = self.now() else { return };
        let lap = self.imp().stopwatch.borrow_mut().lap(now);
        if let Some(lap) = lap {
            self.laps_store().insert(0, &LapItem::new(&lap));
            self.mark_laps();
            self.changed();
        }
    }

    /// Marks the fastest and the slowest lap anew, the others unmarked.
    fn mark_laps(&self) {
        let durations: Vec<Duration> = self
            .imp()
            .stopwatch
            .borrow()
            .laps()
            .iter()
            .map(|lap| lap.duration)
            .collect();
        let extremes = stopwatch::extremes(&durations);
        // The store holds the newest first.
        let last = durations.len().saturating_sub(1);
        for (position, item) in self.lap_items().iter().enumerate() {
            let index = last.saturating_sub(position);
            item.set_mark(match extremes {
                Some((fastest, _)) if fastest == index => Some(messages::FASTEST),
                Some((_, slowest)) if slowest == index => Some(messages::SLOWEST),
                _ => None,
            });
        }
    }

    /// Back to zero, the laps cleared; the stopwatch as it was, which
    /// [`Self::restore`] gives back.
    #[must_use = "the stopwatch as it was is what undoes the reset"]
    pub fn reset(&self) -> Reset {
        let before = self.imp().stopwatch.borrow().clone();
        self.zero();
        Reset {
            before,
            run: self.imp().runs.get(),
        }
    }

    /// Back to zero, the laps cleared, with nothing kept to undo it.
    fn zero(&self) {
        self.imp().runs.set(self.imp().runs.get().wrapping_add(1));
        self.imp().stopwatch.borrow_mut().reset();
        self.laps_store().remove_all();
        self.changed();
    }

    /// The stopwatch `reset` left again, its time and its laps: the reset
    /// undone, where the stopwatch was neither started nor reset since --
    /// a run started since keeps its time and its laps, and an older
    /// reset's Undo restores nothing over a newer one's.
    pub fn restore(&self, reset: &Reset) {
        if self.imp().runs.get() != reset.run {
            return;
        }
        let stopwatch = reset.before.clone();
        let laps = self.laps_store();
        laps.remove_all();
        for lap in stopwatch.laps() {
            laps.insert(0, &LapItem::new(lap));
        }
        self.imp().stopwatch.replace(stopwatch);
        self.mark_laps();
        self.changed();
    }

    /// After a change of its state or its laps: shown anew, and said, to be
    /// kept.
    fn changed(&self) {
        self.restate();
        self.emit_by_name::<()>("changed", &[]);
    }

    /// Writes the states, the laps' count and the time anew.
    fn restate(&self) {
        let imp = self.imp();
        let state = self.state();
        if imp.running.replace(state == State::Running) != (state == State::Running) {
            self.notify_running();
        }
        if imp.paused.replace(state == State::Stopped) != (state == State::Stopped) {
            self.notify_paused();
        }
        let count = imp.stopwatch.borrow().laps().len();
        let label = if count == 0 {
            String::new()
        } else {
            let count = u64::try_from(count).unwrap_or(u64::MAX);
            messages::text(&Text::counted(
                messages::LAPS,
                count,
                vec![Text::Literal(count.to_string())],
            ))
        };
        if *imp.laps_label.borrow() != label {
            imp.laps_label.replace(label);
            self.notify_laps_label();
        }
        self.redraw();
    }

    /// Writes the time counted anew, as the clock says it now.
    pub fn redraw(&self) {
        let imp = self.imp();
        let Some(elapsed) = self.elapsed() else {
            return;
        };
        let face = stopwatch::face(elapsed);
        // Upstream's left-to-right marks after the hours and the minutes.
        let hours = format!("{:02}\u{200e}", face.hours);
        let minutes = format!("{:02}\u{200e}", face.minutes);
        let seconds = format!("{:02}", face.seconds);
        let tenths = face.tenths.to_string();
        let time = format!("{hours}\u{2236}{minutes}\u{2236}{seconds}.{tenths}");
        if set(&imp.hours, hours) {
            self.notify_hours();
        }
        if set(&imp.minutes, minutes) {
            self.notify_minutes();
        }
        if set(&imp.seconds, seconds) {
            self.notify_seconds();
        }
        if set(&imp.tenths, tenths) {
            self.notify_tenths();
        }
        if set(&imp.time, time) {
            self.notify_time();
        }
    }

    /// Its title anew: its name, or "Stopwatch".
    fn retitle(&self) {
        let imp = self.imp();
        let name = imp.name.borrow().clone();
        let title = if name.is_empty() {
            messages::translated(messages::STOPWATCH)
        } else {
            name
        };
        if set(&imp.title, title) {
            self.notify_title();
        }
    }

    /// Calls `then` when the stopwatch changed and is to be kept.
    pub fn connect_changed<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "changed",
            false,
            glib::closure_local!(move |item: &Self| then(item)),
        )
    }
}

/// Sets a text; whether it changed.
fn set(cell: &std::cell::RefCell<String>, value: String) -> bool {
    if *cell.borrow() == value {
        return false;
    }
    cell.replace(value);
    true
}
