// SPDX-License-Identifier: Apache-2.0

//! A desktop session's frames on the machine's screen (roadmap M22.6): the
//! compositor drawing each frame only where it changed, and a frame that
//! changed nothing not at all -- checked against the same frames drawn
//! whole, and measured (measurement 0155).
//!
//! The machine is the desktop machine of [`super::desktop`]. The session's
//! apps draw by themselves as the session starts them, and the test types a
//! sentence on the machine's keyboard; the compositor's frame statistics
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

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{as_ada, served};
use super::pooled::as_root;

/// What starts every line of the measurement.
pub(crate) const MEASURED: &str = "MEASURED 0155";

/// The compositor's process name, as the kernel cuts it to 15 bytes.
pub(crate) const COMMAND: &str = "atomos-composit";

/// The compositor's signal that switches its check on
/// (`atomos_compositor::session::CHECK_SIGNAL`, written again here: this
/// crate depends on none of the desktop's).
const CHECK_SIGNAL: &str = "USR1";

/// The compositor's signals that switch each frame's record on and off,
/// `SIGRTMIN+22` and `SIGRTMIN+23` as `systemd(1)` takes them
/// (`atomos_compositor::session::log_level_signals`), by their numbers
/// under glibc, whose first real-time signal is 34: written again here, as
/// [`CHECK_SIGNAL`] is.
const RECORDS: [&str; 2] = ["56", "57"];

/// The sentence typed, word by word, a key every [`KEY_GAP`].
const TYPED: [&str; 9] = [
    "the", "quick", "brown", "fox", "jumps", "over", "the", "lazy", "dog",
];

/// The time between two keys: a person typing fast.
const KEY_GAP: Duration = Duration::from_millis(120);

/// Each output's frame record, which the compositor says after its
/// statistics as it stops (roadmap M7.75): liveness alone, since QEMU
/// draws in software and its speed is no measure -- the output counted
/// the frames the session drew, and what it said of a fallen rate is
/// printed with the measurement.
fn the_frame_record(machine: &Machine) {
    let record = said(
        machine,
        |line| line.contains(" presented, ") && line.contains(" missed at "),
        Timeout::Answer.duration(),
    );
    println!("{MEASURED}: frame record: {record}");
    let presented = record
        .split_once(" s: ")
        .and_then(|(_, counted)| counted.split_once(" frame"))
        .and_then(|(count, _)| count.parse::<u64>().ok());
    assert!(
        presented.is_some_and(|count| count > 0),
        "the output's frame record counted no frame the session drew: {record}"
    );
    for fell in plain(&machine.said())
        .lines()
        .filter(|line| line.contains(" in a second at "))
    {
        println!("{MEASURED}: rate fell: {fell}");
    }
}

/// The first line of `machine`'s console that `matches`, waited for within
/// `patience`.
pub(crate) fn said(
    machine: &Machine,
    matches: impl Fn(&str) -> bool,
    patience: Duration,
) -> String {
    said_after(machine, 0, matches, patience)
}

/// [`said`], of what the console said past its first `before` bytes (as
/// [`plain`] gives them): a line a program says again once it is started
/// anew, read of the run that said it last.
pub(crate) fn said_after(
    machine: &Machine,
    before: usize,
    matches: impl Fn(&str) -> bool,
    patience: Duration,
) -> String {
    let until = Instant::now() + patience;
    loop {
        let said = plain(&machine.said());
        if let Some(line) = said
            .get(before..)
            .unwrap_or_default()
            .lines()
            .find(|line| matches(line))
        {
            return line.to_owned();
        }
        assert!(
            Instant::now() < until,
            "no such line on the console:\n{}",
            tail(&said)
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the console read every 500 ms for the line; the event it should wait on instead: the console's output, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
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

/// The session's frames on `machine` while its apps draw and a sentence is
/// typed, the check switched on where `checked`: the compositor's
/// statistics line, printed, once it stopped. Where checked, no frame may
/// differ from it drawn whole.
pub(crate) fn frames_of_a_session(
    machine: &Machine,
    port: u16,
    key: &Path,
    checked: bool,
) -> String {
    served(machine);
    if checked {
        signalled(port, key, CHECK_SIGNAL);
        said(
            machine,
            |line| line.contains("the check of every frame against it drawn whole is on"),
            Timeout::Answer.duration(),
        );
    }
    // The apps the session started, drawn and still.
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the apps the session started given ten seconds to draw and hold still; the event it should wait on instead: the compositor's line of each app's first frame, watched on the serial console as said_times waits"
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
    let statistics = said(
        machine,
        |line| line.contains("frames: ") && line.contains(" differing;"),
        Timeout::Answer.duration(),
    );
    println!("{MEASURED}: checked {checked}: {statistics}");
    the_frame_record(machine);
    if checked {
        let console = plain(&machine.said());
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

/// Each frame's record the compositor of `machine` said while `shown` ran
/// (desktop-quality FL-15, roadmap M22.401), as the laptop's prepared run
/// takes them: switched on and off by the log level's signals, sent by
/// ada, whose session it is, at `port` with `key`, each switch waited for
/// as the compositor says it; then read from this boot's journal at debug
/// priority by root (`root` its key), by the compositor's program and its
/// name (the compositor's `frame_record` module says why), and read by the
/// fluidity harness's own reader of them. Liveness alone, since
/// QEMU draws in software and its speed is no measure: records were said,
/// each frame committed with its profile, and some shown at the blank their
/// page flip named.
pub(crate) fn each_frame_s_record_while(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    shown: impl FnOnce(),
) -> Vec<atomos_frametrace::compositor::Record> {
    let [on, off] = RECORDS;
    signalled(port, key, on);
    said(
        machine,
        |line| line.contains("each frame's record is said at debug priority"),
        Timeout::Answer.duration(),
    );
    shown();
    signalled(port, key, off);
    said(
        machine,
        |line| line.contains("each frame's record is no longer said"),
        Timeout::Answer.duration(),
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
