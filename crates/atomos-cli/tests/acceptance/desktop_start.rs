// SPDX-License-Identifier: Apache-2.0

//! A desktop session's start as its unit bounds it (the brief sessionhang,
//! decision 0269): a start that is only slow still comes, and one whose
//! compositor never says it serves is ended at its timeout, tried its count
//! of times, and given up -- its failure giving the screen back to the
//! login screen (the coordinator's ruling 1 on greeter2's review, decision
//! 3), with systemd's word of what failed said on the machine's console,
//! rather than a black screen started again for ever; the consoles come
//! only at the login screen's own failure. Its tries are the unit's
//! ([`atomos_modules::tries::TRIED`]). A drawing unit that fails, as a
//! GPU's driver crashing in it would, fails both starts by dependency and
//! gives the screen to the consoles, no compositor run.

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
use super::desktop::{PERSON, as_ada, console_end};
use super::desktop_shell::{READ, property, said_in_the_journal, said_in_the_journal_of};
use super::login::logged_in;
use super::pooled::as_root;

/// The session's unit, ada's.
const SESSION: &str = "atomos-desktop@ada.service";

/// The unit its failure starts: the login screen's compositor's, with the
/// login screen bound to it.
const SCREEN: &str = "atomos-greeter-session.service";

/// The unit that puts the consoles on the screen, which the login screen's
/// own failure starts, never the session's.
const CONSOLES: &str = "atomos-consoles.service";

/// Where the runtime drop-ins over the session's unit lie: gone at the
/// next start of the machine.
const DROP_INS: &str = "/run/systemd/system/atomos-desktop@ada.service.d";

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
/// [`a_session_that_never_serves_is_given_up_to_the_login_screen`] and
/// [`a_session_that_cannot_start_gives_the_screen_to_the_login_screen`];
/// `key` is ada's, `root` the administrator's.
pub(crate) fn its_starts_are_bounded(machine: &Machine, port: u16, (key, root): (&Path, &Path)) {
    a_session_slow_to_start_still_comes(port, root);
    a_session_that_never_serves_is_given_up_to_the_login_screen(machine, port, root);
    a_session_that_cannot_start_gives_the_screen_to_the_login_screen(machine, port, (key, root));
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

/// The session's compositor put back -- the stand-in's drop-in gone, the
/// login screen its failure started stopped, as a sign-in stops it, its
/// start limit lifted -- and its unit started: the time, a `short-unix`
/// stamp, it serves again, waited for from `since`.
fn compositor_put_back(port: u16, root: &Path, since: f64) -> f64 {
    as_root(
        port,
        root,
        &format!(
            "rm {DROP_INS}/{HUNG} && systemctl daemon-reload && systemctl stop {SCREEN} && \
             systemctl reset-failed {SESSION} && systemctl start --no-block {SESSION}"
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
/// failure starts the login screen's compositor, which comes up, the
/// consoles' unit not run, and systemd's word of what failed -- its unit's
/// description -- is said on the machine's console. Then the compositor is
/// put back and serves again.
pub(crate) fn a_session_that_never_serves_is_given_up_to_the_login_screen(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    let before = whole_property(port, root, CONSOLES, "ExecMainExitTimestampMonotonic");
    let screen_before = whole_property(port, root, SCREEN, "ActiveEnterTimestampMonotonic");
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
    let screen_up = journal_line_at(
        port,
        root,
        given_up,
        &format!("Started {SCREEN}"),
        TRIED.each + Timeout::Start.duration(),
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
    let screen_state = property(port, root, SCREEN, "ActiveState");
    let screen_after = whole_property(port, root, SCREEN, "ActiveEnterTimestampMonotonic");
    let elapsed = given_up - first;
    println!(
        "{READ} {SESSION} that never serves: {starts} starts, {timed_out} of them timed out \
         after {:?}, given up {elapsed:.3} s after its first start (its window {:?}), said \
         {:.3} s after, {state} ({result}); {SCREEN} up {:.3} s after ({screen_state}, \
         {screen_before} -> {screen_after}); {CONSOLES} {before} -> {after}",
        TRIED.each,
        window(),
        failed_to_start - given_up,
        screen_up - given_up
    );
    let screen = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    machine
        .keep(&screen, "a-session-that-never-serves-login-screen.ppm")
        .unwrap_or_else(|why| panic!("the picture of the login screen: {why}"));
    let (status, words) = the_failure_on_the_console(machine, from);
    let served_again = compositor_put_back(port, root, screen_up);
    println!(
        "{READ} systemd's word on the console: {status:?}; {SESSION} serves again {:.3} s \
         after its failure",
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
    assert!(
        screen_state == "active" && screen_after > screen_before,
        "{SCREEN} did not come again: {screen_state}, {screen_before} -> {screen_after}"
    );
    assert_eq!(after, before, "{CONSOLES} ran: {before} -> {after}");
    assert!(
        status.is_some(),
        "systemd said no failure on the console:\n{words}"
    );
}

/// What `ada` reads of a session that cannot start, and of the units its
/// failure starts or must not: the session's unit's state and its result,
/// the login screen's compositor's state and when it last became active,
/// when the consoles' unit last ended, and the console in front.
const AFTER_THE_FAILURE: &str = "systemctl show -p ActiveState -p Result atomos-desktop@ada.service; \
     systemctl show -p ActiveState -p ActiveEnterTimestampMonotonic atomos-greeter-session.service \
     | sed 's/^/screen /'; \
     systemctl show -p ExecMainExitTimestampMonotonic atomos-consoles.service \
     | sed 's/^/consoles /'; \
     printf 'front %s\\n' \"$(cat /sys/class/tty/tty0/active)\"";

/// The number after `prefix` on a line of `said`, `0` where none is.
fn systemd_s_micros(said: &str, prefix: &str) -> u64 {
    said.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .and_then(|at| at.trim().parse().ok())
        .unwrap_or(0)
}

/// A session that cannot start gives the screen back to the login screen
/// (the coordinator's ruling 1 on greeter2's review, decision 3): its
/// compositor killed, by `ada` whose it is, each time systemd starts it
/// again, until the restarts pass systemd's start limit and the session's
/// unit fails for good; its failure starts the login screen's compositor
/// again, whose own start limit bounds any loop, and the consoles' unit
/// does not run -- no console logs anybody in (D-20261226-1715). Read as
/// `ada`, whose session it was, with `keys`' first, and `root` with their
/// second. On a machine that signs her in as it starts, the login screen
/// comes on the second console, in front, her session's failed and not
/// started again, and she signs in there by her keys (the coordinator's
/// note of 2027-01-01 08:3x,
/// [`super::desktop_keys::signed_in_after_the_automatic_login_failed`]).
pub(crate) fn a_session_that_cannot_start_gives_the_screen_to_the_login_screen(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let until = Instant::now() + Timeout::Boot.duration();
    let before = as_ada(port, key, AFTER_THE_FAILURE, "the state before the failure");
    // Its compositor killed, and killed again as the service manager says
    // it started the session anew, until it says it failed to start it.
    let mut said = String::new();
    let failed = asked_as_said(
        machine,
        until,
        || {
            said = logged_in(
                port,
                key,
                &format!(
                    "pid=$(systemctl show -p MainPID --value {SESSION}); \
                     [ \"$pid\" -gt 0 ] && kill -KILL \"$pid\"; {AFTER_THE_FAILURE}"
                ),
            )
            .1;
            said.contains("ActiveState=failed").then_some(())
        },
        |line| {
            line.contains(&format!("]: Started {SESSION}"))
                || line.contains(&format!("]: Failed to start {SESSION}"))
        },
    );
    assert!(
        failed.is_some(),
        "the session never failed for good:\n{said}\n{}",
        tail(&plain(&machine.said()))
    );
    // The login screen's compositor active again once the session's unit
    // failed: read again as the service manager says something of it,
    // until it is, within the bound.
    let failed_at = systemd_s_micros(&before, "screen ActiveEnterTimestampMonotonic=");
    let back = |said: &str| {
        said.lines()
            .any(|line| line.trim() == "screen ActiveState=active")
            && systemd_s_micros(said, "screen ActiveEnterTimestampMonotonic=") > failed_at
    };
    if !back(&said) {
        let screen = asked_as_said(
            machine,
            until,
            || {
                said = as_ada(port, key, AFTER_THE_FAILURE, "the state after the failure");
                back(&said).then_some(())
            },
            |line| line.contains(&format!(" {SCREEN}")),
        );
        assert!(
            screen.is_some(),
            "the login screen never came back:\n{said}\n{}",
            tail(&plain(&machine.said()))
        );
    }
    println!("after the session failed for good:\n{before}\n--\n{said}");
    assert!(
        said.lines().any(|line| line.trim() == "ActiveState=failed"),
        "{said}"
    );
    // The consoles were not put on the screen: their unit ended no later
    // than before the failure.
    assert_eq!(
        systemd_s_micros(&said, "consoles ExecMainExitTimestampMonotonic="),
        systemd_s_micros(&before, "consoles ExecMainExitTimestampMonotonic="),
        "the consoles' unit ran:\n{before}\n--\n{said}"
    );
    // The login screen on the second console, brought to the front: the
    // first is her session's, whose holder still holds it.
    assert!(
        said.lines().any(|line| line.trim() == "front tty2"),
        "{said}"
    );
    let screen = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    machine
        .keep(&screen, "a-session-that-cannot-start-login-screen.ppm")
        .unwrap_or_else(|why| panic!("the picture of the login screen: {why}"));
    let signed =
        super::desktop_keys::signed_in_after_the_automatic_login_failed(machine, port, root);
    assert!(
        signed
            .authenticated
            .contains(&format!("asked to authenticate {PERSON}: authenticated")),
        "{signed:#?}"
    );
    let lines: Vec<&str> = signed.session.lines().collect();
    for line in [
        "ActiveState=active",
        "Name=ada",
        "Active=yes",
        "TTY=tty1",
        "front tty1",
    ] {
        assert!(lines.contains(&line), "{line}: {signed:#?}");
    }
}

/// A drawing unit that fails -- a GPU's driver that crashes or hangs as the
/// unit makes its renderer -- gives the screen to the consoles (decision
/// 0269), never leaves the firmware's logo standing: the session's start
/// job fails by dependency, which systemd answers with the session's own
/// `OnFailure=` (src/core/job.c, `job_finish_and_invalidate`), read here
/// from its journal line, which starts the login screen's compositor
/// again; its start fails the same way, and its own `OnFailure=` starts
/// the consoles' unit; neither compositor runs. Here the unit's program is
/// made to fail as the session is started anew after it failed for good
/// and the login screen it gave the screen to is stopped, as a sign-in
/// stops it
/// ([`a_session_that_cannot_start_gives_the_screen_to_the_login_screen`]):
/// the compositor's own program asked to write its file where no directory
/// is, which ends it with status 1.
pub(crate) fn a_drawing_unit_that_fails_gives_the_screen_to_the_consoles(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    use atomos_modules::desktop::DRAWING;
    let drawing = format!("{DRAWING}.service");
    let session = "atomos-desktop@ada.service";
    let screen = format!("{}.service", atomos_modules::desktop::GREETER_SESSION);
    let consoles = "atomos-consoles.service";
    let path = format!("/run/systemd/system/{drawing}.d");
    let ran = |port, root| -> u64 {
        let at = property(port, root, consoles, "ExecMainExitTimestampMonotonic");
        at.parse()
            .unwrap_or_else(|_| panic!("ExecMainExitTimestampMonotonic of {consoles}: {at}"))
    };
    let before = ran(port, root);
    let now = as_root(
        port,
        root,
        &format!(
            "mkdir -p {path} && printf '[Service]\\nExecStart=\\nExecStart={} --drawing \
             /nonexistent/atomos-drawing/drawing.env\\n' > {path}/{failing} && systemctl \
             daemon-reload && systemctl stop {screen} && systemctl reset-failed {session} && \
             date +%s.%N && systemctl start --no-block {session}",
            atomos_programs::COMPOSITOR.path,
            failing = super::desktop_shell::FAILING,
        ),
    );
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let failed = said_in_the_journal(
        port,
        root,
        since,
        &format!("{drawing}: Failed with result 'exit-code'"),
        Timeout::Start.duration(),
    );
    let answered = said_in_the_journal(
        port,
        root,
        failed,
        &format!("{session}: Triggering OnFailure= dependencies."),
        Timeout::Start.duration(),
    );
    let screen_answered = said_in_the_journal(
        port,
        root,
        answered,
        &format!("{screen}: Triggering OnFailure= dependencies."),
        Timeout::Start.duration(),
    );
    let finished = said_in_the_journal(
        port,
        root,
        screen_answered,
        &format!("Finished {consoles}"),
        Timeout::Start.duration(),
    );
    let after = ran(port, root);
    let state = property(port, root, session, "ActiveState");
    let compositor = property(port, root, session, "MainPID");
    let screen_compositor = property(port, root, &screen, "MainPID");
    let result = property(port, root, &drawing, "Result");
    let put_back = property(port, root, consoles, "Result");
    println!(
        "{READ} {drawing} failed ({result}): {consoles} ran {:.3} s after ({put_back}, \
         {before} -> {after}); {session} {state}, its main process {compositor}",
        finished - failed
    );
    assert_eq!(result, "exit-code");
    assert_eq!(put_back, "success");
    assert!(
        after > before,
        "{consoles} did not run again: {before} -> {after}"
    );
    assert!(
        state != "active" && compositor == "0" && screen_compositor == "0",
        "a compositor ran: {session} {state}, {compositor}; {screen} {screen_compositor}"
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
    as_root(
        port,
        root,
        &format!("rm -r {path} && systemctl daemon-reload"),
    );
}
