// SPDX-License-Identifier: Apache-2.0

//! The watchdog of an app's GTK main loop (roadmap M7.81; the desktop's
//! rulebook, R16.5): [`atomos_watchdog::Watchdog`], marked through the
//! hooks GTK gives -- the one watchdog atomos has, which the user interface
//! library's loop marks at every step of its turn and the kit here until
//! the last app leaves GTK (the block uiremovekits takes this module with
//! the kit).
//!
//! The kit marks each dispatch it can see begin with the name of its
//! [`Handler`]: input reaching a window (its capture phase, before any
//! widget of the app's hears it), a frame's drawing (the frame clock's
//! `before-paint`, before its update, layout and paint), and a worker's
//! report (`worker`), which goes to the watchdog of the main loop its
//! thread runs ([`watch_main_loop`]). The first mark after the loop
//! returned opens a wait and asks the loop to answer as it next returns --
//! an idle at `G_PRIORITY_HIGH`, dispatched before any other source --,
//! which ends it.
//!
//! What GLib dispatches without the kit -- an app's own timer, a reply of
//! D-Bus, a file's callback -- is marked by no handler of the kit's: GLib
//! gives no safe hook into every dispatch. A hang there opens no wait --
//! the main thread, caught in it, marks nothing, and input given to the
//! app meanwhile waits unread -- and only the compositor can see it: its
//! liveness pings the app as it sends it a press of a key or a button or a
//! frame of scrolling, configures a window of it the person laid out anew,
//! or asks it to close a window (`atomos-compositor`'s `liveness` and
//! `responsiveness`), so such a hang is recorded once one of those comes,
//! and not before. On the library's own loop every dispatch is marked.

use std::cell::RefCell;
use std::rc::Rc;

use atomos_watchdog::{Handler, Watchdog};
use gtk::prelude::*;

/// Marks `handler`'s work on `watchdog`, the main loop's ([`Watchdog::dispatching`]):
/// where it opened a wait, the loop answers as it next returns.
pub(crate) fn dispatching(watchdog: &Rc<Watchdog>, handler: Handler) {
    if watchdog.dispatching(handler) {
        answer(watchdog);
    }
}

thread_local! {
    /// The watchdog of the main loop this thread runs, where one watches
    /// it ([`watch_main_loop`]).
    static MAIN_LOOP: RefCell<Option<Rc<Watchdog>>> = const { RefCell::new(None) };
}

/// Makes `watchdog` the watchdog of the main loop this thread runs -- the
/// one the kit's marks outside a window, a worker's report, go to
/// (`mark`) --, or none: the one before, returned. The kit's application
/// makes its own the main loop's as it starts up; a test, one that says to
/// it.
#[must_use = "the watchdog before, which stops as it is dropped where nothing else holds it"]
pub fn watch_main_loop(watchdog: Option<Rc<Watchdog>>) -> Option<Rc<Watchdog>> {
    MAIN_LOOP.with(|main_loop| main_loop.replace(watchdog))
}

/// Marks `handler`'s work on the watchdog of the main loop this thread
/// runs ([`dispatching`]); where none watches it -- a test's main loop, a
/// program of no application --, nothing.
pub(crate) fn mark(handler: Handler) {
    if let Some(watchdog) = MAIN_LOOP.with(|main_loop| main_loop.borrow().clone()) {
        dispatching(&watchdog, handler);
    }
}

/// Asks the main loop to tell `watchdog` it returned, as it next does: an
/// idle at `G_PRIORITY_HIGH`, dispatched before any other source.
fn answer(watchdog: &Rc<Watchdog>) {
    let watchdog = Rc::clone(watchdog);
    let _source = glib::idle_add_local_full(glib::Priority::HIGH, move || {
        watchdog.returned();
        glib::ControlFlow::Break
    });
}

/// The name each of the watchdog's controllers of a window carries, by
/// which a test finds them among the app's.
pub const CONTROLLER: &str = "atomos-watchdog";

/// Marks on `watchdog` the input that reaches `window` -- a key, a button
/// or a touch pressed or released, a scroll -- as its capture phase
/// begins, before any widget of the app's hears it, letting it go on; and
/// each frame of it, as its frame clock begins to paint -- the clock of
/// each surface the window is realized with --, and each frame drawn,
/// which starts the app ([`Watchdog::drawn`]). The kit's application
/// watches each window of its own so; a test, a window with a watchdog
/// that says to it.
pub fn watch_window(window: &gtk::Window, watchdog: &Rc<Watchdog>) {
    let keys = gtk::EventControllerKey::new();
    let marking = Rc::clone(watchdog);
    keys.connect_key_pressed(move |_, _, _, _| {
        dispatching(&marking, Handler::Key);
        glib::Propagation::Proceed
    });
    let marking = Rc::clone(watchdog);
    keys.connect_key_released(move |_, _, _, _| dispatching(&marking, Handler::Key));
    let presses = gtk::GestureClick::new();
    presses.set_button(0);
    let marking = Rc::clone(watchdog);
    presses.connect_pressed(move |gesture, _, _, _| {
        dispatching(&marking, pressed_by(gesture.current_sequence().is_some()));
    });
    let marking = Rc::clone(watchdog);
    presses.connect_released(move |gesture, _, _, _| {
        dispatching(&marking, pressed_by(gesture.current_sequence().is_some()));
    });
    let scrolls = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::BOTH_AXES);
    let marking = Rc::clone(watchdog);
    scrolls.connect_scroll(move |_, _, _| {
        dispatching(&marking, Handler::Scroll);
        glib::Propagation::Proceed
    });
    for controller in [
        keys.upcast::<gtk::EventController>(),
        presses.upcast(),
        scrolls.upcast(),
    ] {
        controller.set_name(Some(CONTROLLER));
        controller.set_propagation_phase(gtk::PropagationPhase::Capture);
        window.add_controller(controller);
    }
    // Realized already, its clock is watched now; realized again, the new
    // surface's clock too.
    let _watched = watch_frames(window, watchdog);
    let drawing = Rc::clone(watchdog);
    window.connect_realize(move |window| {
        let _watched = watch_frames(window, &drawing);
    });
}

/// Marks each frame of `window` on `watchdog` as its frame clock begins to
/// paint, and tells it each frame drawn; `None` where the window has no
/// clock yet, unrealized.
fn watch_frames(window: &gtk::Window, watchdog: &Rc<Watchdog>) -> Option<()> {
    let clock = window.frame_clock()?;
    let marking = Rc::clone(watchdog);
    clock.connect_before_paint(move |_| dispatching(&marking, Handler::Frame));
    let started = Rc::clone(watchdog);
    clock.connect_after_paint(move |_| started.drawn());
    Some(())
}

/// The handler of a press or a release: a touch's where a touch made it,
/// whose sequence the gesture follows, a button's otherwise.
const fn pressed_by(touch: bool) -> Handler {
    if touch {
        Handler::Touch
    } else {
        Handler::Button
    }
}

#[cfg(test)]
mod tests {
    use atomos_watchdog::Handler;

    use super::pressed_by;

    /// Verifies: R16.5. Technique: partition. Oracle: specification.
    ///
    /// A press or a release is a touch's where a touch made it, a
    /// button's otherwise.
    #[test]
    fn a_press_is_marked_as_a_touch_or_a_button() {
        assert_eq!(pressed_by(true), Handler::Touch);
        assert_eq!(pressed_by(false), Handler::Button);
    }
}
