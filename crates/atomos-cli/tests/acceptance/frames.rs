// SPDX-License-Identifier: Apache-2.0

//! A desktop session's frames on the machine's screen (roadmap M22.6): the
//! compositor drawing each frame only where it changed, and a frame that
//! changed nothing not at all -- checked against the same frames drawn
//! whole, and measured (measurement 0155).
//!
//! The session's apps draw by themselves as the session starts them, and
//! the test types a sentence on the machine's keyboard; the compositor's
//! frame statistics, which it says as it stops, are read from the
//! machine's console and printed on lines that start with [`MEASURED`].
//! The console, not the unit's journal: the session's PAM login moves the
//! compositor into the person's session scope, so its lines are not the
//! unit's.
//!
//! **The check.** The compositor's [`CHECK_SIGNAL`] switches on its check
//! of every frame: each, drawn by its damage, is read back before it is
//! shown and held to the same frame drawn whole beside it, and a pixel they
//! differ in is said at error priority, with where it lies. A checked
//! session must say none, and count none differing.
//!
//! An image without the compositor -- before the desktop image's apps and
//! compositor are on the machine (roadmap M12.1) -- has nothing to check
//! or measure; the test says so and ends.

use std::time::{Duration, Instant};

use atomos_testkit::qemu::plain;
use atomos_testkit::timeout::Timeout;

use super::alarms::Desktop;
use super::booted::tail;

/// What starts every line of the measurement.
pub(crate) const MEASURED: &str = "MEASURED 0155";

/// The compositor, as the desktop image carries it.
const COMPOSITOR: &str = "/usr/lib/atomos/atomos-compositor";

/// The compositor's process name, as the kernel cuts it to 15 bytes.
const COMMAND: &str = "atomos-composit";

/// The compositor's signal that switches its check on
/// (`atomos_compositor::session::CHECK_SIGNAL`, written again here: this
/// crate depends on none of the desktop's).
const CHECK_SIGNAL: &str = "USR1";

/// The sentence typed, word by word, a key every [`KEY_GAP`].
const TYPED: [&str; 9] = [
    "the", "quick", "brown", "fox", "jumps", "over", "the", "lazy", "dog",
];

/// The time between two keys: a person typing fast.
const KEY_GAP: Duration = Duration::from_millis(120);

/// Whether `desktop`'s image carries the compositor; said where not.
pub(crate) fn carries_the_compositor(desktop: &Desktop) -> bool {
    let carried = desktop.as_root(&format!(
        "if test -x {COMPOSITOR}; then echo carried; else echo absent; fi"
    ));
    if carried.trim() == "carried" {
        return true;
    }
    println!(
        "{MEASURED}: not taken: the image carries no compositor at {COMPOSITOR} yet \
         (the desktop image, roadmap M12.1)"
    );
    false
}

/// The first line of the machine's console that `matches`, waited for
/// within `patience`.
fn said(desktop: &Desktop, matches: impl Fn(&str) -> bool, patience: Duration) -> String {
    let until = Instant::now() + patience;
    loop {
        let said = plain(&desktop.machine.said());
        if let Some(line) = said.lines().find(|line| matches(line)) {
            return line.to_owned();
        }
        assert!(
            Instant::now() < until,
            "no such line on the console:\n{}",
            tail(&said)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `signal` sent to the compositor, by the person whose session it is.
fn signalled(desktop: &Desktop, signal: &str) {
    desktop.as_ada(&format!(
        "for process in /proc/[0-9]*; do \
           if [ \"$(cat $process/comm 2>/dev/null)\" = {COMMAND} ]; then \
             kill -{signal} ${{process#/proc/}}; fi; done"
    ));
}

/// The session's frames while its apps draw and a sentence is typed, the
/// check switched on where `checked`: the compositor's statistics line,
/// printed, once it stopped. Where checked, no frame may differ from it
/// drawn whole.
pub(crate) fn frames_of_a_session(desktop: &Desktop, checked: bool) -> String {
    said(
        desktop,
        |line| line.contains("serving wayland-"),
        Timeout::Boot.duration(),
    );
    if checked {
        signalled(desktop, CHECK_SIGNAL);
        said(
            desktop,
            |line| line.contains("the check of every frame against it drawn whole is on"),
            Timeout::Answer.duration(),
        );
    }
    // The apps the session started, drawn and still.
    std::thread::sleep(Duration::from_secs(10));
    let started = Instant::now();
    for word in TYPED {
        for letter in word.chars() {
            desktop
                .machine
                .press(&[&letter.to_string()])
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
            std::thread::sleep(KEY_GAP);
        }
        desktop
            .machine
            .press(&["spc"])
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        std::thread::sleep(KEY_GAP);
    }
    println!("{MEASURED}: typed in {:?}", started.elapsed());
    std::thread::sleep(Duration::from_secs(3));
    // The screen as the session left it, kept in the workspace.
    let _ = desktop.machine.screen();
    signalled(desktop, "TERM");
    let statistics = said(
        desktop,
        |line| line.contains("frames: ") && line.contains(" differing;"),
        Timeout::Answer.duration(),
    );
    println!("{MEASURED}: checked {checked}: {statistics}");
    if checked {
        let console = plain(&desktop.machine.said());
        let differed: Vec<&str> = console
            .lines()
            .filter(|line| line.contains("differs from it drawn whole"))
            .collect();
        assert!(
            differed.is_empty(),
            "a frame drawn by its damage differed from it drawn whole:\n{}",
            differed.join("\n")
        );
        assert!(
            statistics.contains(" 0 differing;"),
            "frames differed: {statistics}"
        );
        assert!(
            !statistics.contains(" 0 checked against them drawn whole"),
            "no frame was checked: {statistics}"
        );
    }
    statistics
}
