// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar's clock, as gnome-shell's top bar shows it in gdm mode: the
//! date and the time by the desktop's one writer of times
//! (`atomos_time_notation::clock`) -- gnome-desktop's format of the date
//! and the time, on the 24-hour clock (`calendar::TWELVE_HOURS_BY_DEFAULT`:
//! the person's choice does not reach the greeter), the underscore an en space and each colon a ratio sign, as the shell's
//! own clock shows it -- set again at each minute's start.

use std::rc::Rc;
use std::time::Duration;

use atomos_desktop_kit::calendar;
use atomos_time_notation::clock::{self, Format};
use jiff::civil::DateTime;

/// The time now, in the machine's zone: none where it cannot be said.
pub type Now = Rc<dyn Fn() -> Option<DateTime>>;

/// The machine's clock, in the zone the system names.
#[must_use]
pub fn system() -> Now {
    Rc::new(|| Some(jiff::ZonedDateTime::now().datetime()))
}

/// The clock's face at `time`: gnome-desktop's defaults -- the date, no
/// weekday, no seconds -- in the person's language, on the 24-hour clock
/// (`calendar::TWELVE_HOURS_BY_DEFAULT`).
#[must_use]
pub fn face(time: DateTime) -> String {
    let format = Format {
        twelve_hours: calendar::TWELVE_HOURS_BY_DEFAULT,
        date: true,
        ..Format::default()
    };
    clock::written(format, time, &calendar::Notation, &calendar::words())
}

/// `label` shows the time `now` says, set again at the start of each
/// minute for as long as the label is there.
pub fn follow(label: &gtk::Label, now: Now) {
    let time = now();
    label.set_label(&time.map_or_else(String::new, face));
    let into = time.map_or(0.0, |time| {
        f64::from(time.second()) + f64::from(time.subsec_nanosecond()) / 1e9
    });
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
