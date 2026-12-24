// SPDX-License-Identifier: Apache-2.0

//! A desktop session's start as its unit bounds it (the brief sessionhang,
//! decision 0269): a start that is only slow still comes, and one whose
//! compositor never says it serves is ended at its timeout, tried its count
//! of times, and given up -- its failure putting the consoles on the
//! screen, with systemd's word of what failed on them, rather than a black
//! screen started again for ever. Its tries are the unit's
//! ([`atomos_modules::tries::TRIED`]).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_modules::tries::{SESSION_STOPPED, TRIED};
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::console_lines::asked_as_said;
use super::desktop::{as_ada, console_end};
use super::desktop_shell::{READ, property, said_in_the_journal_of};
use super::login::logged_in;
use super::pooled::as_root;

/// The session's unit.
const SESSION: &str = "atomos-desktop.service";

/// The unit its failure starts, which puts the consoles on the screen.
const CONSOLES: &str = "atomos-consoles.service";

/// Where the runtime drop-ins over the session's unit lie: gone at the
/// next start of the machine.
const DROP_INS: &str = "/run/systemd/system/atomos-desktop.service.d";

/// The drop-in that holds each start of the session back within its main
/// process, before it becomes the compositor.
const SLOW: &str = "50-slow.conf";

/// The drop-in that runs, in the compositor's place, a program that never
/// says it serves.
const HUNG: &str = "50-hung.conf";

/// The window of the session's tries, as its unit's stop bounds them.
fn window() -> Duration {
    TRIED.window(SESSION_STOPPED.bound())
}

/// The time of the first line of the journal at or after `since` (a
/// `short-unix` stamp) that holds `words`, waited for within `within`.
fn journal_line_at(port: u16, root: &Path, since: f64, words: &str, within: Duration) -> f64 {
    said_in_the_journal_of(port, root, ("", since), words, within)
}

/// `script`, run as root once the session's drop-ins are read anew and its
/// start limit is lifted (`systemctl reset-failed`), then the session
/// started anew without waiting for its start: the machine's time just
/// before it, a `short-unix` stamp.
fn started_anew(port: u16, root: &Path, script: &str) -> f64 {
    let now = as_root(
        port,
        root,
        &format!(
            "mkdir -p {DROP_INS} && {script} && systemctl daemon-reload && systemctl \
             reset-failed {SESSION} && date +%s.%N && systemctl restart --no-block {SESSION}"
        ),
    );
    now.trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"))
}

/// A whole number of `property` of `unit`.
fn whole_property(port: u16, root: &Path, unit: &str, name: &str) -> u64 {
    let said = property(port, root, unit, name);
    said.parse()
        .unwrap_or_else(|_| panic!("{name} of {unit}: {said}"))
}

/// How many lines of the session's unit's journal since `since` (a
/// `short-unix` stamp) hold `words`.
fn lines_since(port: u16, root: &Path, since: f64, words: &str) -> u32 {
    let said = as_root(
        port,
        root,
        &format!(
            "journalctl --no-pager -b -o cat -u {SESSION} --since=@{since:.6} | grep -c -F \
             '{words}' || true"
        ),
    );
    said.trim()
        .parse()
        .unwrap_or_else(|_| panic!("the count of {words:?}: {said}"))
}

/// A session's starts as its unit bounds them, on one session in this
/// order: [`a_session_slow_to_start_still_comes`],
/// [`a_session_that_never_serves_is_given_up_to_the_consoles`] and
/// [`a_session_that_cannot_start_gives_the_screen_to_the_consoles`]; `key`
/// is ada's, `root` the administrator's.
pub(crate) fn its_starts_are_bounded(machine: &Machine, port: u16, (key, root): (&Path, &Path)) {
    a_session_slow_to_start_still_comes(port, root);
    a_session_that_never_serves_is_given_up_to_the_consoles(machine, port, root);
    a_session_that_cannot_start_gives_the_screen_to_the_consoles(machine, port, key);
}

/// A session whose start is slow still comes: each start of its unit held
/// back two thirds of a try ([`TRIED`]) in its main process -- a shell
/// that waits and then becomes the unit's own compositor, which says it
/// serves as the main process, so that the wait is within the one timeout
/// systemd sets the start, as a slow compositor's would be -- eight times
/// the slowest start of measurement 0477, comes up once, after that wait
/// and within its try, and is never started again.
pub(crate) fn a_session_slow_to_start_still_comes(port: u16, root: &Path) {
    let held = TRIED.each * 2 / 3;
    let since = started_anew(
        port,
        root,
        &format!(
            "argv=$(systemctl show -P ExecStart {SESSION} | sed -n \
             's/^.*argv\\[\\]=\\([^;]*\\) ;.*$/\\1/p') && test -n \"$argv\" && printf \
             '[Service]\\nExecStart=\\nExecStart=/usr/bin/sh -c \"sleep {:.3} && exec %s\"\\n' \
             \"$argv\" > {DROP_INS}/{SLOW}",
            held.as_secs_f64()
        ),
    );
    let starting = journal_line_at(
        port,
        root,
        since,
        &format!("Starting {SESSION}"),
        Timeout::Start.duration(),
    );
    let started = journal_line_at(
        port,
        root,
        starting,
        &format!("Started {SESSION}"),
        TRIED.each + Timeout::Start.duration(),
    );
    let (state, result) = (
        property(port, root, SESSION, "ActiveState"),
        property(port, root, SESSION, "Result"),
    );
    let starts = lines_since(port, root, since, &format!("Starting {SESSION}"));
    println!(
        "{READ} {SESSION} held back {held:?} at its start: up {:.3} s after it began \
         ({state}, {result}), {starts} start(s)",
        started - starting
    );
    as_root(
        port,
        root,
        &format!("rm {DROP_INS}/{SLOW} && systemctl daemon-reload"),
    );
    assert!(
        started - starting >= held.as_secs_f64(),
        "up {:.3} s after its start, before the {held:?} it was held back",
        started - starting
    );
    assert!(
        started - starting < TRIED.each.as_secs_f64(),
        "up {:.3} s after its start, past its try of {:?}",
        started - starting,
        TRIED.each
    );
    assert_eq!((state.as_str(), result.as_str()), ("active", "success"));
    assert_eq!(starts, 1, "the slow start was not the session's one start");
}

/// systemd's line of the session's failure on the machine's console since
/// `from`, if any, and all that was said there since, plain. On QEMU's
/// machines the serial line is `/dev/console`, as the kernel's command
/// line names it last, and the line is shortened in its middle to the
/// console's width, its description's end kept.
fn the_failure_on_the_console(machine: &Machine, from: usize) -> (Option<String>, String) {
    let words = plain(machine.said().get(from..).unwrap_or_default());
    let status = words
        .lines()
        .find(|line| line.contains("Failed to start") && line.contains("ada's session"))
        .map(str::to_owned);
    (status, words)
}

/// The session's compositor put back -- the stand-in's drop-in gone, its
/// start limit lifted -- and its unit started: the time, a `short-unix`
/// stamp, it serves again, waited for from `since`.
fn compositor_put_back(port: u16, root: &Path, since: f64) -> f64 {
    as_root(
        port,
        root,
        &format!(
            "rm {DROP_INS}/{HUNG} && systemctl daemon-reload && systemctl reset-failed {SESSION} \
             && systemctl start --no-block {SESSION}"
        ),
    );
    journal_line_at(
        port,
        root,
        since,
        &format!("Started {SESSION}"),
        Timeout::Start.duration(),
    )
}

/// A session whose compositor never says it serves -- a program in its
/// place that waits for ever -- is ended at each try's timeout and started
/// again, [`TRIED`]'s count of times, then given up by its start limit
/// within the window its tries make, measured from its first start; its
/// failure starts the consoles' unit, which runs again, the screen shows a
/// console, and systemd's word of what failed -- its unit's description --
/// is said on the machine's console. Then the compositor is put back and
/// serves again.
pub(crate) fn a_session_that_never_serves_is_given_up_to_the_consoles(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    let before = whole_property(port, root, CONSOLES, "ExecMainExitTimestampMonotonic");
    let from = console_end(machine);
    let since = started_anew(
        port,
        root,
        &format!(
            "printf '[Service]\\nExecStart=\\nExecStart=/usr/bin/sleep infinity\\n' > \
             {DROP_INS}/{HUNG}"
        ),
    );
    let first = journal_line_at(
        port,
        root,
        since,
        &format!("Starting {SESSION}"),
        Timeout::Start.duration(),
    );
    let given_up = journal_line_at(
        port,
        root,
        first,
        // systemd's word of its start limit; the unit's result stays the
        // first failure's, its tries' timeout (systemd 257, as read on the
        // serial line of this test's machine).
        &format!("{SESSION}: Start request repeated too quickly."),
        window() + Timeout::Start.duration(),
    );
    let finished = journal_line_at(
        port,
        root,
        given_up,
        &format!("Finished {CONSOLES}"),
        Timeout::Start.duration(),
    );
    let timed_out = lines_since(port, root, since, "start operation timed out");
    let starts = lines_since(port, root, since, &format!("Starting {SESSION}"));
    // systemd's word of what failed, said once its start limit refused the
    // start after the tries.
    let failed_to_start = journal_line_at(
        port,
        root,
        given_up,
        &format!("Failed to start {SESSION}"),
        Timeout::Start.duration(),
    );
    let (state, result) = (
        property(port, root, SESSION, "ActiveState"),
        property(port, root, SESSION, "Result"),
    );
    let after = whole_property(port, root, CONSOLES, "ExecMainExitTimestampMonotonic");
    let consoles_result = property(port, root, CONSOLES, "Result");
    let elapsed = given_up - first;
    println!(
        "{READ} {SESSION} that never serves: {starts} starts, {timed_out} of them timed out \
         after {:?}, given up {elapsed:.3} s after its first start (its window {:?}), said \
         {:.3} s after, {state} ({result}); {CONSOLES} finished {:.3} s after ({consoles_result}, \
         {before} -> {after})",
        TRIED.each,
        window(),
        failed_to_start - given_up,
        finished - given_up
    );
    let console = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    let black = console.share_of([0, 0, 0], 0);
    let (status, words) = the_failure_on_the_console(machine, from);
    let served_again = compositor_put_back(port, root, finished);
    println!(
        "{READ} systemd's word on the console: {status:?}; {SESSION} serves again {:.3} s \
         after its failure, the screen {black:.3} black",
        served_again - given_up
    );
    assert_eq!((starts, timed_out), (TRIED.count, TRIED.count));
    assert!(
        elapsed >= f64::from(TRIED.count) * TRIED.each.as_secs_f64(),
        "given up {elapsed:.3} s after its first start, before its {} tries of {:?}",
        TRIED.count,
        TRIED.each
    );
    assert!(
        elapsed <= window().as_secs_f64(),
        "given up {elapsed:.3} s after its first start, past its window of {:?}",
        window()
    );
    assert_eq!((state.as_str(), result.as_str()), ("failed", "timeout"));
    assert_eq!(consoles_result, "success");
    assert!(
        after > before,
        "{CONSOLES} did not run again: {before} -> {after}"
    );
    assert!(
        black > 0.5,
        "the screen shows no console: {black:.3} of it black, the commonest colour {:?}",
        console.commonest()
    );
    assert!(
        status.is_some(),
        "systemd said no failure on the console:\n{words}"
    );
}

/// What `ada` reads of a session that cannot start, and of the unit its
/// failure starts: the session's unit's state and its result, the consoles'
/// unit's result, and the framebuffer console's name and whether it is
/// bound to the virtual consoles.
const AFTER_THE_FAILURE: &str = "systemctl show -p ActiveState -p Result atomos-desktop.service; \
     systemctl show -p Result -p ExecMainStatus -p ExecMainExitTimestampMonotonic \
     atomos-consoles.service | sed 's/^/consoles /'; \
     for console in /sys/class/vtconsole/vtcon*; do \
     echo \"vtconsole $(cat $console/bind) $(cat $console/name)\"; done";

/// A session that cannot start leaves no logo standing (decision 0269):
/// its compositor killed, by `ada` whose it is, each time systemd starts it
/// again, until the restarts pass its start limit and the session's unit
/// fails for good; its failure starts the unit that puts every console
/// back on the screen -- a run of it that ends after the check began --,
/// which the framebuffer console then holds bound, and the screen shows a
/// console rather than the logo or the session's last frame.
pub(crate) fn a_session_that_cannot_start_gives_the_screen_to_the_consoles(
    machine: &Machine,
    port: u16,
    key: &Path,
) {
    // When the consoles' unit last ended, if it ran before in this boot --
    // an earlier check's failure may have started it: its run for this
    // failure is one that ends after.
    let before = as_ada(
        port,
        key,
        "systemctl show -p ExecMainExitTimestampMonotonic --value atomos-consoles.service",
        "the consoles' last run",
    )
    .trim()
    .to_owned();
    // Its compositor killed, and killed again as the service manager says
    // it started the session anew, until it says it failed to start it.
    let until = Instant::now() + Timeout::Boot.duration();
    let mut said = String::new();
    let failed = asked_as_said(
        machine,
        until,
        || {
            said = logged_in(
                port,
                key,
                &format!(
                    "pid=$(systemctl show -p MainPID --value atomos-desktop.service); \
                     [ \"$pid\" -gt 0 ] && kill -KILL \"$pid\"; {AFTER_THE_FAILURE}"
                ),
            )
            .1;
            said.contains("ActiveState=failed").then_some(())
        },
        |line| {
            line.contains("]: Started atomos-desktop.service")
                || line.contains("]: Failed to start atomos-desktop.service")
        },
    );
    assert!(
        failed.is_some(),
        "the session never failed for good:\n{said}\n{}",
        tail(&plain(&machine.said()))
    );
    // The consoles' unit runs once the session's has failed: read again as
    // the service manager says something of it, until it ran anew, within
    // the bound.
    let ran = |said: &str| {
        said.lines().any(|line| {
            line.strip_prefix("consoles ExecMainExitTimestampMonotonic=")
                .is_some_and(|at| at.trim() != "0" && at.trim() != before)
        })
    };
    if !ran(&said) {
        let consoles = asked_as_said(
            machine,
            until,
            || {
                said = as_ada(port, key, AFTER_THE_FAILURE, "the state after the failure");
                ran(&said).then_some(())
            },
            |line| line.contains(" atomos-consoles.service"),
        );
        assert!(
            consoles.is_some(),
            "the consoles' unit never ran:\n{said}\n{}",
            tail(&plain(&machine.said()))
        );
    }
    println!("after the session failed for good:\n{said}");
    for line in [
        "ActiveState=failed",
        "consoles Result=success",
        "consoles ExecMainStatus=0",
    ] {
        assert!(
            said.lines().any(|said| said.trim() == line),
            "{line:?} in\n{said}"
        );
    }
    assert!(
        said.lines()
            .any(|line| line.starts_with("vtconsole 1 ") && line.contains("frame buffer device")),
        "the framebuffer console is not bound to the consoles:\n{said}"
    );
    let screen = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    let console = screen.share_of([0, 0, 0], 0);
    assert!(
        console > 0.5,
        "the screen shows no console: {console:.3} of it black, the commonest colour {:?}",
        screen.commonest()
    );
}
