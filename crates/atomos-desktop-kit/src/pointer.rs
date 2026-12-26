// SPDX-License-Identifier: Apache-2.0

//! The pointer's motion as a person makes it (the desktop's rulebook,
//! R22.11; roadmap M22.426): a window of the kit's apps passes on no motion
//! GTK makes up itself.
//!
//! GTK lays a window out again whenever a widget's size may have changed
//! -- a label given new text always asks for it -- and, where the pointer
//! rests over the window, then makes up a motion at the pointer's place,
//! so that the widget under it is known again after the layout moved
//! (`gtkwindow.c`'s layout asks `gdk_surface_request_motion`, and
//! `gdk_surface_ensure_motion` makes the event). That motion bears no
//! time, `GDK_CURRENT_TIME`; a motion the compositor sends bears its
//! clock's milliseconds, zero only in the one millisecond of each 49.7
//! days its 32 bits wrap through. All of this is read in GTK 4.18.6's
//! sources, the GTK the desktop is built on (decision 0104): the mark is
//! GTK's habit, no promise of its API, and the compositor's test
//! `a_page_whose_values_change_under_a_resting_pointer_shows_no_scrollbar`
//! fails where a later GTK drops it.
//!
//! A `GtkScrolledWindow` shows its overlay scrollbar on every motion over
//! it and fades it out two seconds after it last showed it; a page whose
//! values change each second under a resting pointer --
//! the System Monitor's Resources page on the test laptop, image r7 --
//! drew its scrollbar's five-pixel strip at the display's refresh for most
//! of each second, 478 commits of the strip in 15 s against 23 of its
//! values, with nobody at the seat.
//!
//! A scrollbar is shown when a person scrolls or moves over it, not when a
//! number changes. Every window of a kit app ([`crate::program`]) is given
//! [`synthetic_motion_stopped`]: a controller of the capture phase, the
//! first to see each event, stops a motion that bears no time before any
//! widget of the window sees it. GTK's own tooltips ignore the same motion
//! by the same mark (`_gtk_tooltip_handle_event`). What GTK does for the
//! pointer before any widget sees an event -- the widget it enters and
//! leaves, its hover state, the cursor's shape -- it still does for this
//! motion, and a motion the compositor sends reaches every widget as
//! before.

use gtk::gdk;
use gtk::prelude::*;

/// Whether an event of `kind` bearing `time` is a motion GTK made up
/// itself: a motion of no time, `GDK_CURRENT_TIME`.
#[must_use]
pub fn synthetic(kind: gdk::EventType, time: u32) -> bool {
    kind == gdk::EventType::MotionNotify && time == gdk::CURRENT_TIME
}

/// Stops every motion GTK makes up itself ([`synthetic`]) at `window`,
/// before any of its widgets sees it.
pub fn synthetic_motion_stopped(window: &impl IsA<gtk::Window>) {
    let stopped = gtk::EventControllerLegacy::new();
    stopped.set_propagation_phase(gtk::PropagationPhase::Capture);
    stopped.set_name(Some(CONTROLLER));
    stopped.connect_event(|_, event| {
        if synthetic(event.event_type(), event.time()) {
            glib::Propagation::Stop
        } else {
            glib::Propagation::Proceed
        }
    });
    window.as_ref().add_controller(stopped);
}

/// The name of the controller [`synthetic_motion_stopped`] gives a window,
/// by which a test finds it.
pub const CONTROLLER: &str = "atomos-synthetic-motion-stopped";

#[cfg(test)]
mod tests {
    use gtk::gdk;

    use super::synthetic;

    /// Verifies: M22.426. Technique: partition by the event's kind and its
    /// time. Oracle: GTK 4.18's mark of its own motion,
    /// `gdk_motion_event_new (..., GDK_CURRENT_TIME, ...)` in
    /// `gdk_surface_ensure_motion`.
    #[test]
    fn a_motion_of_no_time_is_gtk_s_own_and_any_other_event_is_not() {
        assert!(synthetic(gdk::EventType::MotionNotify, gdk::CURRENT_TIME));
        assert!(!synthetic(gdk::EventType::MotionNotify, 1));
        assert!(!synthetic(gdk::EventType::MotionNotify, u32::MAX));
        assert!(!synthetic(gdk::EventType::ButtonPress, gdk::CURRENT_TIME));
        assert!(!synthetic(gdk::EventType::EnterNotify, gdk::CURRENT_TIME));
    }
}
