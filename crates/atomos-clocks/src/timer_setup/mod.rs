// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-setup.vala`, `data/ui/timer-setup.ui`; ported to Rust,
//! the carry into the larger fields bounded at 99:59:59.
//!
//! The setup of a new timer (GNOME Clocks' `Timer.Setup`,
//! `src/timer-setup.vala`, `data/ui/timer-setup.ui`): the quick starts and
//! hours, minutes and seconds. The name and the colour are the dialog's
//! rows (decision 0267).
//!
//! A number typed into the minutes or the seconds beyond 59 is carried
//! into the larger fields, the hours holding 99 at most; upstream's
//! `int.parse` overflowed on a long number (F25). The fields show two
//! digits at least, and read left to right in every language.

mod imp;

use atomos_clocks_model::timer::{self, Timer};
use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;

glib::wrapper! {
    /// The setup of a new timer.
    pub struct TimerSetup(ObjectSubclass<imp::TimerSetup>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl TimerSetup {
    /// Connects the fields (from `constructed`).
    fn wire(&self) {
        let imp = self.imp();
        // Hours, a ratio sign, minutes, a ratio sign and seconds read left to
        // right in every language.
        imp.time_grid.set_direction(gtk::TextDirection::Ltr);
        for spin in [&*imp.h_spinbutton, &*imp.m_spinbutton, &*imp.s_spinbutton] {
            spin.connect_output(|spin| {
                spin.set_text(&format!("{:02}", spin.value_as_int()));
                glib::Propagation::Stop
            });
            // Writes the value with its zeros now; the signal comes with
            // the next change.
            spin.set_text(&format!("{:02}", spin.value_as_int()));
            spin.connect_changed(glib::clone!(
                #[weak(rename_to = setup)]
                self,
                move |spin| setup.typed(spin)
            ));
        }
        imp.m_spinbutton.connect_input(glib::clone!(
            #[weak(rename_to = setup)]
            self,
            #[upgrade_or_default]
            move |spin| Some(Ok(setup.carry_minutes(&spin.text())))
        ));
        imp.s_spinbutton.connect_input(glib::clone!(
            #[weak(rename_to = setup)]
            self,
            #[upgrade_or_default]
            move |spin| Some(Ok(setup.carry_seconds(&spin.text())))
        ));
    }

    /// A field's text changed: the duration is said anew -- as soon as it
    /// is typed, not only when the field loses the focus. A field set from
    /// outside first empties, which is not said, so that a duration of
    /// zero does not flicker (`update_duration`). A field typed into is its
    /// window's focus, whether the window is active or not.
    fn typed(&self, spin: &gtk::SpinButton) {
        let focused = spin.delegate().is_some_and(|text| text.is_focus());
        if focused || !spin.text().is_empty() {
            self.emit_by_name::<()>("duration-changed", &[&self.duration()]);
        }
    }

    /// The minutes typed, what is beyond 59 carried into the hours.
    fn carry_minutes(&self, text: &str) -> f64 {
        let imp = self.imp();
        let (hours, minutes) =
            timer::carry_minutes(field(imp.h_spinbutton.value_as_int()), entered(text));
        imp.h_spinbutton.set_value(f64::from(hours));
        f64::from(minutes)
    }

    /// The seconds typed, what is beyond 59 carried into the minutes and
    /// the hours.
    fn carry_seconds(&self, text: &str) -> f64 {
        let imp = self.imp();
        let (hours, minutes, seconds) = timer::carry_seconds(
            field(imp.h_spinbutton.value_as_int()),
            field(imp.m_spinbutton.value_as_int()),
            entered(text),
        );
        imp.h_spinbutton.set_value(f64::from(hours));
        imp.m_spinbutton.set_value(f64::from(minutes));
        f64::from(seconds)
    }

    /// A quick start: the fields set to `minutes`, and the timer started.
    fn quick_start(&self, minutes: i32) {
        let imp = self.imp();
        imp.h_spinbutton.set_value(f64::from(minutes / 60));
        imp.m_spinbutton.set_value(f64::from(minutes % 60));
        imp.s_spinbutton.set_value(0.0);
        self.emit_by_name::<()>("start-timer", &[]);
    }

    /// Sets the fields.
    pub fn set_fields(&self, hours: u32, minutes: u32, seconds: u32) {
        let imp = self.imp();
        imp.h_spinbutton.set_value(f64::from(hours));
        imp.m_spinbutton.set_value(f64::from(minutes));
        imp.s_spinbutton.set_value(f64::from(seconds));
    }

    /// The duration the fields hold, in seconds, as typed (`get_duration`).
    #[must_use]
    pub fn duration(&self) -> u32 {
        let imp = self.imp();
        timer::setup_duration(
            parsed(&imp.h_spinbutton.text()),
            parsed(&imp.m_spinbutton.text()),
            parsed(&imp.s_spinbutton.text()),
        )
    }

    /// The timer of `id` the fields describe, stopped, without a name.
    #[must_use]
    pub fn timer(&self, id: String) -> Timer {
        Timer::new(id, self.duration(), String::new())
    }

    /// Calls `then` with the duration whenever it changes.
    pub fn connect_duration_changed<F: Fn(&Self, u32) + 'static>(
        &self,
        then: F,
    ) -> glib::SignalHandlerId {
        self.connect_closure(
            "duration-changed",
            false,
            glib::closure_local!(move |setup: &Self, duration: u32| then(setup, duration)),
        )
    }

    /// Calls `then` when a quick start is chosen.
    pub fn connect_start_timer<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "start-timer",
            false,
            glib::closure_local!(move |setup: &Self| then(setup)),
        )
    }
}

/// A field's text as a number: a negative one, typed on the way to a
/// number, as it is, and anything else that is not a number as 0.
fn parsed(text: &str) -> i64 {
    text.trim().parse().unwrap_or(0)
}

/// A number typed into a field that carries: what is not a whole number of
/// 0 or more counts as 0.
fn entered(text: &str) -> u64 {
    text.trim().parse().unwrap_or(0)
}

/// A field's value, 0 at least.
fn field(value: i32) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{entered, field, parsed};

    #[test]
    fn fields_read_as_upstream_reads_them() {
        assert_eq!(parsed(" 12 "), 12);
        assert_eq!(parsed("-3"), -3, "the model counts a negative field as 0");
        assert_eq!(parsed("x"), 0);
        assert_eq!(entered("75"), 75);
        assert_eq!(entered("-1"), 0);
        assert_eq!(entered("99999999999999999999999"), 0);
        assert_eq!(field(-1), 0);
        assert_eq!(field(7), 7);
    }
}
