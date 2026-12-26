// SPDX-License-Identifier: Apache-2.0

//! A desktop session's frames on the machine's screen (roadmap M22.6): the
//! compositor drawing each frame only where it changed, and a frame that
//! changed nothing not at all -- checked against the same frames drawn
//! whole, and measured (measurement 0155).
//!
//! The machine is the desktop machine of [`super::desktop`]. Every app of
//! the kit is opened by its name on the session bus, as a launcher opens it,
//! and draws, and the test types a sentence on the machine's keyboard; the
//! compositor's frame statistics
//! and each output's frame record, which it says as it stops, are read
//! from the machine's console and printed on lines that start with
//! [`MEASURED`]. The console, not the
//! unit's journal: the session's PAM login moves the compositor into the
//! person's session scope, so its lines are not the unit's.
//!
//! **The check.** The compositor's [`CHECK_SIGNAL`] switches on its check
//! of every frame: each, drawn by its damage, is read back before it is
//! shown and held to the same frame drawn whole over it, and a pixel they
//! differ in is said at error priority, with where it lies. A checked
//! session must say none, and count none differing.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::desktop::{app_identifiers, as_ada, console_end, console_past, served, until_logged_in};
use super::desktop_apps::opened;
use super::pooled::as_root;

/// What starts every line of the measurement.
pub(crate) const MEASURED: &str = "MEASURED 0155";

/// The compositor's process name, as the kernel cuts it to 15 bytes.
pub(crate) const COMMAND: &str = "atomos-composit";

/// The compositor's signal that switches its check on
/// (`atomos_compositor::session::CHECK_SIGNAL`, written again here: this
/// crate depends on none of the desktop's).
const CHECK_SIGNAL: &str = "USR1";

/// The log level's signals as `systemd(1)` takes them, which switch the
/// compositor's debug detail -- each frame's record among it -- on and off
/// (`atomos_compositor::session::log_level_signals`): sent to the session's
/// unit as an administrator sends them, by `systemctl kill` to its main
/// process, the compositor.
const LOG_LEVEL: [&str; 2] = ["SIGRTMIN+22", "SIGRTMIN+23"];

/// The session's unit, whose main process is the compositor.
const SESSION_UNIT: &str = "atomos-desktop.service";

/// The sentence typed, word by word, a key every [`KEY_GAP`].
const TYPED: [&str; 9] = [
    "the", "quick", "brown", "fox", "jumps", "over", "the", "lazy", "dog",
];

/// The time between two keys: a person typing fast.
const KEY_GAP: Duration = Duration::from_millis(120);

/// Each output's frame record, which the compositor says after its
/// statistics as it stops (roadmap M7.75), read from what the console said
/// past `from`: liveness alone, since QEMU draws in software and its speed
/// is no measure -- the output counted the frames the session drew, and
/// what it said of a fallen rate is printed with the measurement.
fn the_frame_record(machine: &Machine, from: usize) {
    let record_line = |line: &str| line.contains(" presented, ") && line.contains(" missed at ");
    let console = console_past(
        machine,
        from,
        ("the output's frame record", Timeout::Answer.duration()),
        |said| said.lines().any(record_line),
    );
    let record = console
        .lines()
        .find(|line| record_line(line))
        .expect("the line waited for");
    println!("{MEASURED}: frame record: {record}");
    let presented = record
        .split_once(" s: ")
        .and_then(|(_, counted)| counted.split_once(" frame"))
        .and_then(|(count, _)| count.parse::<u64>().ok());
    assert!(
        presented.is_some_and(|count| count > 0),
        "the output's frame record counted no frame the session drew: {record}"
    );
    for fell in console
        .lines()
        .filter(|line| line.contains(" in a second at "))
    {
        println!("{MEASURED}: rate fell: {fell}");
    }
}

/// Whether `line` is the compositor's statistics of its frames, which it
/// says as it stops (`atomos_compositor::statistics`).
pub(crate) fn statistics_line(line: &str) -> bool {
    line.contains("frames: ") && line.contains(" differing;")
}

/// `signal` sent to the compositor by `ada`, whose session it is, logged in
/// over SSH at `port` with `key`.
fn signalled(port: u16, key: &Path, signal: &str) {
    as_ada(
        port,
        key,
        &format!(
            "for process in /proc/[0-9]*; do \
               if [ \"$(cat $process/comm 2>/dev/null)\" = {COMMAND} ]; then \
                 kill -{signal} ${{process#/proc/}}; fi; done"
        ),
        &format!("the compositor could not be sent SIG{signal}"),
    );
}

/// The session's frames on `machine` while every app of the kit, opened by
/// its name on the session bus, draws and a sentence is typed, the check
/// switched on before them where `checked`: the compositor's
/// statistics line, printed, once it stopped. Where checked, no frame may
/// differ from it drawn whole. `ada` is logged in first
/// ([`until_logged_in`]), and what the compositor says is read from what
/// the console said after this began: a compositor before the one that
/// serves now -- stopped as a claim at boot stopped the workload -- said
/// its own statistics.
pub(crate) fn frames_of_a_session(
    machine: &Machine,
    port: u16,
    key: &Path,
    checked: bool,
) -> String {
    served(machine.watched());
    until_logged_in(machine, port, key);
    let from = console_end(machine);
    if checked {
        signalled(port, key, CHECK_SIGNAL);
        let _ = console_past(
            machine,
            from,
            ("the check switched on", Timeout::Answer.duration()),
            |said| said.contains("the check of every frame against it drawn whole is on"),
        );
    }
    // Every app of the kit opened by its name on the session bus, as a
    // launcher opens it -- the session starts none at login -- each window
    // drawn under the check, and still.
    opened(port, key, &app_identifiers());
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the apps opened given ten seconds to draw and hold still; the event it should wait on instead: the compositor's line of each app's first frame, watched on the serial console as said_times waits"
    )]
    std::thread::sleep(Duration::from_secs(10));
    let started = Instant::now();
    for word in TYPED {
        for letter in word.chars() {
            machine
                .press(&[&letter.to_string()])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            #[expect(
                clippy::disallowed_methods,
                reason = "typing's pace: a person's gap between two keys, part of what the frames are measured under"
            )]
            std::thread::sleep(KEY_GAP);
        }
        machine
            .press(&["spc"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        #[expect(
            clippy::disallowed_methods,
            reason = "typing's pace: a person's gap between two keys, part of what the frames are measured under"
        )]
        std::thread::sleep(KEY_GAP);
    }
    println!("{MEASURED}: typed in {:?}", started.elapsed());
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the session given three seconds to draw what was typed; the event it should wait on instead: the compositor's line of the frame after the last key, watched on the serial console as said_times waits"
    )]
    std::thread::sleep(Duration::from_secs(3));
    // The screen as the session left it, kept in the workspace.
    let _ = machine.screen();
    signalled(port, key, "TERM");
    let console = console_past(
        machine,
        from,
        ("the compositor's statistics", Timeout::Answer.duration()),
        |said| said.lines().any(statistics_line),
    );
    let statistics = console
        .lines()
        .find(|line| statistics_line(line))
        .expect("the line waited for")
        .to_owned();
    println!("{MEASURED}: checked {checked}: {statistics}");
    the_frame_record(machine, from);
    if checked {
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

/// The compositor of `machine` switched by the log level's `signal`
/// ([`LOG_LEVEL`]), sent by root (`root` its key) at `port` to the
/// session's unit as an administrator sends it, and waited for until it
/// says `said` of its debug detail.
fn debug_detail_switched(machine: &Machine, port: u16, root: &Path, (signal, said): (&str, &str)) {
    let from = console_end(machine);
    let _ = as_root(
        port,
        root,
        &format!("systemctl kill --kill-whom=main --signal={signal} {SESSION_UNIT}"),
    );
    let _ = console_past(
        machine,
        from,
        (
            "the compositor's word of its debug detail",
            Timeout::Answer.duration(),
        ),
        |console| console.contains(said),
    );
}

/// Each frame's record the compositor of `machine` said while `shown` ran
/// (desktop-quality FL-15, roadmap M22.401), as the laptop's prepared run
/// takes them: its debug detail switched on and off by the log level's
/// signals ([`debug_detail_switched`]), each switch waited for as the
/// compositor says it; then read from this boot's journal at debug
/// priority by root (`root` its key, at `port`), by the compositor's
/// program and its name (the compositor's `frame_record` module says why),
/// and read by the fluidity harness's own reader of them. Liveness alone,
/// since QEMU draws in software and its speed is no measure: records were
/// said, each frame committed with its profile, and some shown at the
/// blank their page flip named.
pub(crate) fn each_frame_s_record_while(
    machine: &Machine,
    port: u16,
    root: &Path,
    shown: impl FnOnce(),
) -> Vec<atomos_frametrace::compositor::Record> {
    let [on, off] = LOG_LEVEL;
    debug_detail_switched(
        machine,
        port,
        root,
        (
            on,
            "each frame's record and each client's end are said at debug priority",
        ),
    );
    shown();
    debug_detail_switched(
        machine,
        port,
        root,
        (
            off,
            "each frame's record and each client's end are no longer said",
        ),
    );
    let lines = as_root(
        port,
        root,
        "journalctl -b -q --no-pager -o cat --priority=debug..debug \
         _EXE=/usr/lib/atomos/atomos-compositor --identifier=atomos-compositor",
    );
    let records = atomos_frametrace::compositor::read(&lines)
        .unwrap_or_else(|error| panic!("{}:\n{lines}", atomos_error::said(&error)));
    let committed: Vec<_> = records
        .iter()
        .filter(|record| record.submit_us.is_some())
        .collect();
    let shown = records
        .iter()
        .filter(|record| record.presented.is_some())
        .count();
    let missed = records
        .iter()
        .filter(|record| record.missed == Some(true))
        .count();
    println!(
        "{MEASURED}: each frame's record: {} said, {} committed, {shown} shown at their \
         flip's blank, {missed} past the blank they aimed at",
        records.len(),
        committed.len(),
    );
    assert!(
        !committed.is_empty(),
        "no frame committed was said:\n{lines}"
    );
    assert!(
        committed.iter().all(|record| record.profile.is_some()),
        "a frame committed without its profile:\n{lines}"
    );
    assert!(shown > 0, "no frame was said shown:\n{lines}");
    records
}
