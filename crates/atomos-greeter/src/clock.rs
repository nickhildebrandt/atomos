// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/panel.js`; ported to Rust and GLib, its format gnome-desktop's
//! as the model words it, set again at each minute's start.
//!
//! The top bar's clock, as gnome-shell's top bar shows it in gdm mode: the
//! date and the time in gnome-desktop's format (`text::CLOCK`, translated
//! per language), finished as the shell's own clock finishes it -- the
//! underscore an en space, each colon a ratio sign
//! (`atomos_shell_model::clock`) -- and set again at each minute's start.

use std::rc::Rc;
use std::time::Duration;

use atomos_greeter_model::text;
use atomos_shell_model::clock::{finished, prepared};

use crate::messages::translated;

/// The time now, in the machine's zone: none where GLib cannot say it.
pub type Now = Rc<dyn Fn() -> Option<glib::DateTime>>;

/// The machine's clock.
#[must_use]
pub fn system() -> Now {
    Rc::new(|| glib::DateTime::now_local().ok())
}

/// `time` in `format`, a translated one, as the clock shows it; in the
/// English format where a translation is not one GLib writes, and empty
/// where neither is.
#[must_use]
pub fn written(time: &glib::DateTime, format: &str) -> String {
    time.format(&prepared(format))
        .or_else(|_| time.format(text::CLOCK.identifier))
        .map_or_default(|formatted| finished(&formatted))
}

/// The clock's face at `time`: its words in the person's language.
#[must_use]
pub fn face(time: &glib::DateTime) -> String {
    written(time, &translated(text::CLOCK))
}

/// `label` shows the time `now` says, set again at the start of each
/// minute for as long as the label is there.
pub fn follow(label: &gtk::Label, now: Now) {
    let time = now();
    label.set_label(&time.as_ref().map_or_else(String::new, face));
    let into = time.map_or(0.0, |time| time.seconds());
    let left = Duration::from_secs_f64((60.0 - into).clamp(0.001, 60.0));
    glib::timeout_add_local_once(
        left,
        glib::clone!(
            #[weak]
            label,
            move || follow(&label, now)
        ),
    );
}
