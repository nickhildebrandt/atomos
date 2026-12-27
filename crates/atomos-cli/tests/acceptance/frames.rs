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

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

<<<<<<< 0f483eae02
use super::booted::tail;
use super::desktop::{as_ada, line_said_after, served};
||||||| 9cf6fc58702b
use super::booted::tail;
use super::desktop::{as_ada, served};
=======
use super::desktop::{as_ada, console_end, console_past, served};
>>>>>>> caa90019f4

/// What starts every line of the measurement.
pub(crate) const MEASURED: &str = "MEASURED 0155";

/// The compositor's process name, as the kernel cuts it to 15 bytes.
pub(crate) const COMMAND: &str = "atomos-composit";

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

<<<<<<< 0f483eae02
/// The first line of `machine`'s console that `matches`, waited for within
/// `patience` as the machine says more.
pub(crate) fn said(machine: &Machine, matches: impl Fn(&str) -> bool, patience: Timeout) -> String {
    said_after(machine, 0, matches, patience)
||||||| 9cf6fc58702b
/// The first line of `machine`'s console that `matches`, waited for within
/// `patience`.
pub(crate) fn said(
    machine: &Machine,
    matches: impl Fn(&str) -> bool,
    patience: Duration,
) -> String {
    said_after(machine, 0, matches, patience)
=======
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
>>>>>>> caa90019f4
}

<<<<<<< 0f483eae02
/// [`said`], of what the console said past its first `before` bytes, as
/// QEMU wrote them ([`Machine::said`]'s length then): a line a program says
/// again once it is started anew, read of the run that said it last.
pub(crate) fn said_after(
    machine: &Machine,
    before: usize,
    matches: impl Fn(&str) -> bool,
    patience: Timeout,
) -> String {
    line_said_after(machine, before, patience, matches)
        .unwrap_or_else(|said| panic!("no such line on the console:\n{}", tail(&said)))
||||||| 9cf6fc58702b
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
=======
/// Whether `line` is the compositor's statistics of its frames, which it
/// says as it stops (`atomos_compositor::statistics`).
pub(crate) fn statistics_line(line: &str) -> bool {
    line.contains("frames: ") && line.contains(" differing;")
>>>>>>> caa90019f4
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
/// differ from it drawn whole. What the compositor says is read from what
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
    let from = console_end(machine);
    if checked {
        signalled(port, key, CHECK_SIGNAL);
        let _ = console_past(
            machine,
<<<<<<< 0f483eae02
            |line| line.contains("the check of every frame against it drawn whole is on"),
            Timeout::Answer,
||||||| 9cf6fc58702b
            |line| line.contains("the check of every frame against it drawn whole is on"),
            Timeout::Answer.duration(),
=======
            from,
            ("the check switched on", Timeout::Answer.duration()),
            |said| said.contains("the check of every frame against it drawn whole is on"),
>>>>>>> caa90019f4
        );
    }
    // The apps the session started, drawn and still.
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): the apps the session started given ten seconds to draw and hold still; the event it should wait on instead: the compositor's line of each app's first frame, watched on the serial console as Machine::until_said waits"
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
        reason = "debt (ci/pauses.tsv): the session given three seconds to draw what was typed; the event it should wait on instead: the compositor's line of the frame after the last key, watched on the serial console as Machine::until_said waits"
    )]
    std::thread::sleep(Duration::from_secs(3));
    // The screen as the session left it, kept in the workspace.
    let _ = machine.screen();
    signalled(port, key, "TERM");
    let console = console_past(
        machine,
<<<<<<< 0f483eae02
        |line| line.contains("frames: ") && line.contains(" differing;"),
        Timeout::Answer,
||||||| 9cf6fc58702b
        |line| line.contains("frames: ") && line.contains(" differing;"),
        Timeout::Answer.duration(),
=======
        from,
        ("the compositor's statistics", Timeout::Answer.duration()),
        |said| said.lines().any(statistics_line),
>>>>>>> caa90019f4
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
