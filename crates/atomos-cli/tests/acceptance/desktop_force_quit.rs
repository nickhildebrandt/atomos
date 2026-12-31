// SPDX-License-Identifier: Apache-2.0

//! Force Quit ends a frozen app's whole unit (roadmap M22.460,
//! measurement 0423): on the desktop QEMU machine, after its frozen app was
//! shown as not responding ([`super::desktop::a_frozen_app_is_shown_as_not_responding`]),
//! the Calculator frozen again with a storm of processes in its unit and
//! ended by the person's choice in the close dialog, another app's unit
//! running on beside it.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Instant;

use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::{Machine, plain};

use super::booted::tail;
use super::desktop::{
    APPS_GROUP, NOT_RESPONDING, as_ada, counted_saying, every_app_stopped, freeze_apps,
    lines_saying, settled,
};
use super::desktop_apps::{focused_by_the_person, opened};

/// How many processes the Calculator's unit is given beside its own
/// before the person's Force Quit ([`force_quit_ends_a_frozen_app_s_whole_unit`]).
const STORM: usize = 1000;

/// The Calculator's ID, by which a launcher opens it.
const CALCULATOR_ID: &str = "de.ts13.atomos.Calculator";

/// The Calculator's unit.
const CALCULATOR: &str = "app-de.ts13.atomos.Calculator.service";

/// Another app's unit, beside the Calculator's.
const NEIGHBOUR: &str = "app-de.ts13.atomos.Neighbour.service";

/// The Calculator frozen with [`STORM`] processes in its unit beside its
/// own ([`the_calculator_with_a_storm`]), another app's unit running beside
/// it, and the close dialog shown over its window; the person chooses
/// Force Quit by the keyboard, Wait having the focus and Force Quit before
/// it (roadmap M22.460): the compositor says it ended the Calculator's
/// whole unit, her manager says the unit ended once every process of its
/// group is gone, none of the processes it held is left, and the other
/// app's unit runs on. The times are said and judged as liveness alone
/// (rule 45; measurement 0423 has a build machine's).
pub(crate) fn force_quit_ends_a_frozen_app_s_whole_unit(
    machine: &Machine,
    port: u16,
    key: &Path,
    root: &Path,
) {
    let held = the_calculator_with_a_storm(machine, port, key);
    freeze_apps(port, root, true);
    let said_before = lines_saying(machine, NOT_RESPONDING);
    machine
        .press(&["shift"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = machine.waiting_for(
        "the frozen app said not to respond",
        Timeout::Answer.duration(),
        |said| counted_saying(said, NOT_RESPONDING) > said_before,
    );
    assert!(
        counted_saying(&said, NOT_RESPONDING) > said_before,
        "the frozen app was not said to be not responding\n{}",
        tail(&plain(&said))
    );
    let _dialog = settled(machine, "the close dialog");
    let now = super::pooled::as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let chosen = Instant::now();
    machine
        .press_together(&["shift", "tab"])
        .and_then(|()| machine.press(&["spc"]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = |since: f64, words: &str| {
        super::desktop_shell::said_in_the_journal(
            port,
            root,
            since,
            words,
            Timeout::Answer.duration(),
        )
    };
    // Each read from the choice on: the manager may say the unit ended
    // before the compositor's line is written.
    let ended = said(
        since,
        &format!("its app's unit {CALCULATOR} killed whole through its control group"),
    );
    let gone = said(since, &format!("{CALCULATOR}: Failed with result 'signal'"));
    println!(
        "the Calculator's unit of {} processes: killed {:.3} s and ended {:.3} s after the \
         machine's clock read before the choice, both read {:?} after Force Quit was chosen",
        held.len(),
        ended - since,
        gone - since,
        chosen.elapsed()
    );
    let left = super::pooled::as_root(
        port,
        root,
        &format!(
            "for pid in {}; do state=$(cut -d' ' -f3 /proc/$pid/stat 2>/dev/null) && [ \
             \"$state\" != Z ] && echo $pid; done; true",
            held.join(" ")
        ),
    );
    assert_eq!(left.trim(), "", "processes of the Calculator's unit left");
    freeze_apps(port, root, false);
    as_ada(
        port,
        key,
        &format!("systemctl --user is-active {NEIGHBOUR} && systemctl --user stop {NEIGHBOUR}"),
        "the other app's unit did not run on",
    );
    let _empty = every_app_stopped(machine, port, key);
}

/// The Calculator alone on the screen, drawn, with [`STORM`] processes in
/// its unit beside its own -- started by a scope of ada's own in her
/// apps' slice and moved into the Calculator's group, as she may move her
/// processes between her units, each ignoring `SIGTERM`, so that her
/// manager's own stop of the unit once its main process ended, `SIGTERM`
/// to the rest and `SIGKILL` only after its stop timeout (90 s), cannot
/// empty it within the test's bound: only the whole group's kill can (the
/// breaker of a Force Quit that signals the main process alone) --, and
/// another app's unit,
/// [`NEIGHBOUR`], running beside it: the processes of the Calculator's
/// unit, by their numbers.
fn the_calculator_with_a_storm(machine: &Machine, port: u16, key: &Path) -> Vec<String> {
    let empty = every_app_stopped(machine, port, key);
    // Opened as a launcher opens it: its unit runs it as the session
    // bus's service, which shows a window for the call it was started for
    // and for none started by its manager alone (apps on first use).
    opened(port, key, &[CALCULATOR_ID]);
    let deadline = Instant::now() + Timeout::Boot.duration();
    while settled(machine, "the Calculator") == empty {
        assert!(
            Instant::now() < deadline,
            "the Calculator drew no window\n{}",
            tail(&plain(&machine.said()))
        );
    }
    // Shown without the focus, as a window an app shows of its own: the
    // person's act gives it, as the key pressed to it asks.
    focused_by_the_person(machine, port, key, CALCULATOR_ID);
    let group = format!("{APPS_GROUP}/{CALCULATOR}");
    let held = as_ada(
        port,
        key,
        &format!(
            "systemd-run --user --quiet --scope --slice=app.slice \
             --unit=atomos-force-quit-storm.scope -- sh -c 'trap \"\" TERM; for i in $(seq \
             {STORM}); do sleep 600 </dev/null >/dev/null 2>&1 & echo $! > \
             \"$0/cgroup.procs\"; done' \"{group}\" \
             && systemd-run --user --quiet --collect --unit={NEIGHBOUR} sleep 600 \
             && cat \"{group}/cgroup.procs\""
        ),
        "the Calculator's unit was not given its storm",
    );
    let held: Vec<String> = held.split_whitespace().map(str::to_owned).collect();
    assert!(
        held.len() > STORM,
        "its unit holds {} processes",
        held.len()
    );
    held
}
