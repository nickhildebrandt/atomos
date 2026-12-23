// SPDX-License-Identifier: Apache-2.0

//! The main loop run by a test, each way bounded: until a condition holds,
//! while a time the test lets pass passes, and until what is pending is
//! dispatched.
//!
//! A test waits for an event -- a signal, a frame, a reply, a state its
//! window reaches -- and the main loop runs until it comes: each turn
//! dispatches what is ready and blocks for the next source, a tick at most,
//! so that a condition nothing signals is looked at again. The bound only
//! ends a wait whose event never comes, and is counted on the process's own
//! time -- the clock less what any of its threads waited for a processor
//! ([`atomos_testkit::own_time::Within`]): the gate machines run at two
//! to four times their processors, and a wait bounded on the clock ended
//! there while the app was still kept from a processor (2026-12-23: the
//! Sound Recorder's "did not happen in time", among fourteen apps' copies
//! of a wait on the clock that slept between looks).

use std::time::Duration;

use atomos_testkit::own_time::Within;
use atomos_testkit::timeout::Timeout;
use gtk::glib;

/// How often a wait for a condition looks again: the tick that wakes an
/// iteration which would otherwise wait for an event.
const TICK: Duration = Duration::from_millis(10);

/// Runs the main loop until `done`, or `within` has passed; whether `done`
/// holds. The main loop is the default context's, and its tick is added to
/// the thread's default: a test that has pushed a context of its own as
/// the thread's default waits there by hand, or its tick is that context's.
pub fn ran_until(within: &Within, done: impl Fn() -> bool) -> bool {
    let tick = glib::timeout_add_local(TICK, || glib::ControlFlow::Continue);
    let context = glib::MainContext::default();
    // `done` is asked once a turn and its answer kept: a condition may take
    // what it looks at, as a test's record of requests does, and a second
    // look would find it gone (2026-12-23: the Sound Recorder's "the meter
    // runs anew").
    let mut happened = done();
    while !happened && !within.passed() {
        context.iteration(true);
        happened = done();
    }
    tick.remove();
    happened
}

/// Runs the main loop until `done`, then until nothing is pending: what the
/// event set off has run.
///
/// # Panics
///
/// When `done` does not hold within [`Timeout::Answer`] of the process's own
/// time: a test failing, which says `what` did not happen, at its caller.
#[track_caller]
pub fn until(what: &str, done: impl Fn() -> bool) {
    until_within(what, Timeout::Answer, done);
}

/// Runs the main loop until `done`, and no further: the wait for a window
/// whose loop never idles while it works -- a spinner turning, a clock
/// ticking -- where running on until nothing is pending runs the work to
/// its end (2026-12-23: the Weather's window closed while its forecast is
/// fetched, whose fetch [`until`] ran on to its 20 s deadline).
///
/// # Panics
///
/// When `done` does not hold within [`Timeout::Answer`] of the process's own
/// time, at the caller.
#[track_caller]
pub fn until_only(what: &str, done: impl Fn() -> bool) {
    waited(what, Timeout::Answer, done, None);
}

/// [`until`], within `bound` of the process's own time: a start's for what a
/// program the test started does once it is up (§5d rule 35).
///
/// # Panics
///
/// When `done` does not hold within `bound`, at the caller.
#[track_caller]
pub fn until_within(what: &str, bound: Timeout, done: impl Fn() -> bool) {
    waited(what, bound, done, None);
    drained(&Within::new(bound.duration()));
}

/// [`until`], and where `done` does not hold in time, the failure says
/// what `state` says of the moment it gave up as well: what the window
/// shows, what its work is doing -- so that a wait that ran out names its
/// cause in its first capture (2026-12-23: an extraction's "did not happen
/// in time", twice, with nothing to tell a work that never ended from a
/// toast that was missed).
///
/// # Panics
///
/// When `done` does not hold within [`Timeout::Answer`], at the caller.
#[track_caller]
pub fn until_telling(what: &str, done: impl Fn() -> bool, state: impl Fn() -> String) {
    waited(what, Timeout::Answer, done, Some(&state));
    drained(&Within::new(Timeout::Answer.duration()));
}

/// The wait of [`until_within`], [`until_only`] and [`until_telling`]:
/// what it says is made whether or not it fails, `state` read at the moment
/// it ends.
#[track_caller]
fn waited(what: &str, bound: Timeout, done: impl Fn() -> bool, state: Option<&dyn Fn() -> String>) {
    let within = Within::new(bound.duration());
    let happened = ran_until(&within, done);
    let said = unhappened(what, &within, bound, state.map(|state| state()));
    assert!(happened, "{said}");
}

/// What a failed wait says: `what` did not happen within `within`, the
/// bound of `bound`, and how things stood then, where that is known.
fn unhappened(what: &str, within: &Within, bound: Timeout, state: Option<String>) -> String {
    let said = format!(
        "{what} did not happen within {:?} of the test's own time, {bound:?}'s bound",
        within.bound()
    );
    match state {
        Some(state) => format!("{said}; then {state}"),
        None => said,
    }
}

/// Runs the main loop while `time` passes on a timer of its own, and no
/// further: the time a test lets pass as its subject -- a pause the app
/// keeps, a recording run on, the ticks of a clock -- each source that
/// comes due in it dispatched as it comes, in the main loop's order of
/// time, never by a look at the clock between sleeps (§5d rule 44).
///
/// # Panics
///
/// When the timer is not dispatched within `time` and [`Timeout::Answer`]
/// of the process's own time: a loop held by its own work, at the caller.
#[track_caller]
pub fn passed(time: Duration) {
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    // A timer that fires after a failed wait finds only its flag.
    glib::timeout_add_local_once(time, {
        let fired = std::rc::Rc::clone(&fired);
        move || fired.set(true)
    });
    let within = Within::new(time + Timeout::Answer.duration());
    assert!(
        ran_until(&within, || fired.get()),
        "{time:?} did not pass within {:?} of the test's own time",
        within.bound()
    );
}

/// Dispatches what the main loop has pending until nothing is, or
/// `within` has passed: a loop that never idles -- an animation, a source
/// that runs on -- is not waited on past it.
pub fn drained(within: &Within) {
    let context = glib::MainContext::default();
    while !within.passed() && context.iteration(false) {}
}

#[cfg(test)]
mod tests {
    use atomos_testkit::own_time::Within;
    use atomos_testkit::timeout::Timeout;

    use super::unhappened;

    #[test]
    fn a_failed_wait_says_what_did_not_happen_and_how_things_stood() {
        let bound = Timeout::Answer.duration();
        let within = Within::new(bound);
        let said = format!(
            "the work ends did not happen within {bound:?} of the test's own time, Answer's bound"
        );
        assert_eq!(
            unhappened("the work ends", &within, Timeout::Answer, None),
            said
        );
        assert_eq!(
            unhappened(
                "the work ends",
                &within,
                Timeout::Answer,
                Some("the session works on".to_owned())
            ),
            format!("{said}; then the session works on")
        );
    }
}
