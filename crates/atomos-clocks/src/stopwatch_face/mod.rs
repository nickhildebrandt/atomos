// SPDX-License-Identifier: GPL-3.0-or-later

//! The stopwatch (GNOME Clocks 51.0's `Stopwatch.Face`,
//! `src/stopwatch-face.vala`, `data/ui/stopwatch-face.ui`): hours,
//! minutes, seconds and the tenth, Start, Pause and Resume, Lap and Clear,
//! and the laps, the newest first.
//!
//! The stopwatch counts the time since boot, which goes on while the
//! machine sleeps (F7); the face redraws it on every frame while it runs
//! and is shown, and not at all otherwise, as upstream. Escape pauses a
//! running stopwatch and resets a paused one (`escape_pressed`). Below
//! 400 sp the window makes it `compact`, which draws the time smaller, so
//! that it fits a 360 px window (new in the port: upstream's ran past both
//! edges).

mod imp;

use atomos_clocks_model::stopwatch::{self, State};
use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::binding;
use crate::clock::Clock;
use crate::lap_item::LapItem;
use crate::lap_row::LapRow;
use crate::messages;

glib::wrapper! {
    /// The stopwatch.
    pub struct StopwatchFace(ObjectSubclass<imp::StopwatchFace>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl StopwatchFace {
    /// Counts by `clock`.
    pub fn attach(&self, clock: &Clock) {
        let _ = self.imp().clock.set(clock.clone());
        self.show();
    }

    /// Binds the laps (from `constructed`).
    fn wire(&self) {
        let imp = self.imp();
        // The time reads hours, minutes and seconds left to right in every
        // language.
        imp.time_container.set_direction(gtk::TextDirection::Ltr);
        imp.laps_list
            .bind_model(Some(self.laps()), |item| binding::row_of(item, LapRow::new));
        // A mirror, not a binding: a style class has no property to bind
        // (R4.5).
        self.connect_compact_notify(|face| style(face, "compact", face.compact()));
        self.laps().connect_items_changed(glib::clone!(
            #[weak(rename_to = face)]
            self,
            move |laps, _, _, _| {
                face.imp().container.set_valign(if laps.n_items() == 0 {
                    gtk::Align::Center
                } else {
                    gtk::Align::Fill
                });
            }
        ));
        self.show();
    }

    /// The laps' items, the newest first.
    fn laps(&self) -> &gio::ListStore {
        self.imp().laps.get_or_init(gio::ListStore::new::<LapItem>)
    }

    /// The laps' items, the newest first.
    #[must_use]
    pub fn lap_items(&self) -> Vec<LapItem> {
        self.laps().iter::<LapItem>().flatten().collect()
    }

    /// Where the stopwatch is.
    #[must_use]
    pub fn state(&self) -> State {
        self.imp().stopwatch.borrow().state()
    }

    /// The time since boot, by the clock: zero before it is given one, and
    /// none where the kernel would not say it ([`Clock::boot`]).
    fn now(&self) -> Option<std::time::Duration> {
        self.imp()
            .clock
            .get()
            .map_or(Some(std::time::Duration::ZERO), Clock::boot)
    }

    /// Start, Pause or Resume (`on_start_btn_clicked`).
    pub fn primary(&self) {
        let Some(now) = self.now() else { return };
        {
            let mut stopwatch = self.imp().stopwatch.borrow_mut();
            match stopwatch.state() {
                State::Reset | State::Stopped => stopwatch.start(now),
                State::Running => stopwatch.stop(now),
            }
        }
        self.show();
    }

    /// Lap while it runs, Clear while it is paused (`on_clear_btn_clicked`).
    pub fn secondary(&self) {
        match self.state() {
            State::Running => self.lap(),
            State::Stopped => {
                self.imp().start_btn.grab_focus();
                self.reset();
            }
            State::Reset => {}
        }
    }

    /// Takes a lap.
    fn lap(&self) {
        let Some(now) = self.now() else { return };
        let lap = self.imp().stopwatch.borrow_mut().lap(now);
        if let Some(lap) = lap {
            self.laps().insert(0, &LapItem::new(&lap));
            self.imp().laps_revealer.set_reveal_child(true);
        }
    }

    /// Back to zero, the laps cleared.
    fn reset(&self) {
        let imp = self.imp();
        imp.stopwatch.borrow_mut().reset();
        imp.laps_revealer.set_reveal_child(false);
        self.laps().remove_all();
        self.show();
    }

    /// Escape: pauses a running stopwatch, resets a paused one; whether it
    /// did anything (`escape_pressed`).
    #[must_use]
    pub fn escape(&self) -> bool {
        match self.state() {
            State::Reset => return false,
            State::Running => self.primary(),
            State::Stopped => self.reset(),
        }
        true
    }

    /// Shows the state: the buttons, the styles and the time, and the frame
    /// callback.
    fn show(&self) {
        let imp = self.imp();
        let state = self.state();
        let (primary, secondary) = match state {
            State::Reset => (messages::START, messages::LAP),
            State::Running => (messages::PAUSE, messages::LAP),
            State::Stopped => (messages::RESUME, messages::CLEAR),
        };
        self.set_text(
            &imp.primary_label,
            messages::translated(primary),
            "primary-label",
        );
        self.set_text(
            &imp.secondary_label,
            messages::translated(secondary),
            "secondary-label",
        );
        self.action_set_enabled("stopwatch.secondary", state != State::Reset);
        // A mirror, not a binding: style classes have no property to bind
        // (R4.5).
        style(&*imp.start_btn, "suggested-action", state != State::Running);
        style(
            &*imp.clear_btn,
            "destructive-action",
            state == State::Stopped,
        );
        style(
            &*imp.time_container,
            "stopped-stopwatch",
            state == State::Reset,
        );
        style(
            &*imp.time_container,
            "running-stopwatch",
            state == State::Running,
        );
        style(
            &*imp.time_container,
            "paused-stopwatch",
            state == State::Stopped,
        );
        self.follow();
        self.draw();
    }

    /// Redraws the time on every frame while it runs and is shown.
    fn follow(&self) {
        let imp = self.imp();
        let wanted = self.state() == State::Running && self.is_mapped();
        let ticking = imp.ticking.borrow().is_some();
        if wanted && !ticking {
            let id = self.add_tick_callback(|face, _| {
                face.draw();
                glib::ControlFlow::Continue
            });
            imp.ticking.replace(Some(id));
        } else if !wanted && let Some(id) = imp.ticking.take() {
            id.remove();
        }
    }

    /// Writes the time counted (`update_time_label`).
    fn draw(&self) {
        let imp = self.imp();
        let Some(now) = self.now() else { return };
        let elapsed = imp.stopwatch.borrow().elapsed(now);
        let face = stopwatch::face(elapsed);
        // Upstream's left-to-right marks after the hours and the minutes.
        self.set_text(&imp.hours, format!("{:02}\u{200e}", face.hours), "hours");
        self.set_text(
            &imp.minutes,
            format!("{:02}\u{200e}", face.minutes),
            "minutes",
        );
        self.set_text(&imp.seconds, format!("{:02}", face.seconds), "seconds");
        self.set_text(&imp.tenths, face.tenths.to_string(), "tenths");
    }

    /// Sets a text property, and says so only when it changed.
    fn set_text(&self, cell: &std::cell::RefCell<String>, value: String, property: &str) {
        if *cell.borrow() != value {
            cell.replace(value);
            self.notify(property);
        }
    }
}

/// Adds or removes a style class.
fn style(widget: &impl IsA<gtk::Widget>, class: &str, on: bool) {
    if on {
        widget.add_css_class(class);
    } else {
        widget.remove_css_class(class);
    }
}
