// SPDX-License-Identifier: Apache-2.0

//! A machine whose start fails off trial -- its version marked good, a file
//! system of `local-fs.target` that does not mount -- enters systemd's
//! emergency mode, and says there what failed and what a person can do,
//! with no login and no shell (D-20261226-1715; the brief emergencywords):
//! `atomos-init emergency`, run by the hardening module's drop-in over
//! `emergency.service` on every image, says the version in the form of a
//! good start, the failed unit by its description in the sentence of a
//! boot that cannot start -- the boot menu's step -- and that the machine
//! waits, on the serial line and on the screen; Enter tries the start
//! again, the default target isolated, which fails again and says it again.
//! And the breaker: the drop-in taken away, systemd's own words come back,
//! "After logging in", and sulogin's refusal.
//!
//! The mount is the test's own, laid over the root at boot
//! (`Fitting::Laid`): a file system of a type no kernel has, required by
//! `local-fs.target`, so that it fails at once and at every try.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};

use atomos_qemu::machine;
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{
    self, Machine, Machines, booted_from, described, plain, user_network, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::booted::tail;
use crate::acceptance::building::{
    built, enrolled_firmware, its_raw_disk, laying, signing_keys, started_from,
};

/// The test's mount, which fails: its unit, named after where it mounts.
const BROKEN: &str = "/etc/systemd/system/broken.mount";

/// What the mount says it is.
const DESCRIBED: &str = "Broken Mount of the emergency test";

/// What systemd says of each try of the mount that failed, on the serial
/// line: the unit's name, and its description (v257.13, `src/core/mount.c`'s
/// status message).
const FAILED_TO_MOUNT: &str = "Failed to mount broken.mount - Broken Mount of the emergency test";

/// What the machine says of its version, as at a good start.
const VERSION: &str = "atomos-init: the version is ";

/// How the sentence of a start that cannot go on begins, up to the failed
/// units it names: the test's mount among them, beside any other a machine
/// fails on its way into the mode -- a desktop's start that raced the
/// mode's, say.
const CANNOT_START: &str = "atomos cannot start: starting the system failed (";

/// The test's mount as the sentence names it, its description quoted.
const NAMED: &str = "\"Broken Mount of the emergency test\"";

/// How the sentence ends: the boot menu's step, the one step.
const STEP: &str = " failed); choose the version before or its atomos Setup in the boot menu, \
                    which holding the space bar shows as the machine starts; if neither starts, \
                    start the machine from an atomos installation medium.";

/// Whether `line` is the sentence of a start that cannot go on, naming the
/// test's mount, with the boot menu's step.
fn the_sentence(line: &str) -> bool {
    line.contains(CANNOT_START) && line.contains(NAMED) && line.trim_end().ends_with(STEP)
}

/// How many times `said` holds the sentence.
fn sentences(said: &str) -> usize {
    said.lines().filter(|line| the_sentence(line)).count()
}

/// What the machine does there, said last.
const WAITS: &str = "atomos-init: emergency mode: there is no login and no shell here; the \
                     machine waits, and Enter tries its start again";

/// What it says once Enter is pressed.
const TRIED_AGAIN: &str = "atomos-init: Enter: the machine's start is tried again";

/// What systemd's own emergency mode says: an invitation to log in.
const SYSTEMD_S: &str = "You are in emergency mode. After logging in";

/// The drop-in over `emergency.service` that runs atomos's message
/// (`atomos_config::expectations::MESSAGE_DROP_IN`).
const MESSAGE: &str = "/etc/systemd/system/emergency.service.d/30-atomos-message.conf";

/// The mode's words as `said` on the serial line, the last time: the
/// version's line, the sentence of what failed and what the machine does,
/// which its console on the screen is given alike.
fn the_mode_s_words(said: &str) -> String {
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    let at = lines
        .windows(2)
        .rposition(|pair| matches!(pair, [version, cannot] if version.contains(VERSION) && the_sentence(cannot)))
        .expect("the version's line before the sentence, as said_in_emergency_mode holds");
    let (version, cannot) = (lines[at], lines[at + 1]);
    format!(
        "{}\n{}\n{WAITS}\n",
        &version[version.find(VERSION).unwrap_or_default()..],
        &cannot[cannot.find(CANNOT_START).unwrap_or_default()..]
    )
}

/// The lines a console drew on `screen` down to the last it drew on.
fn lines_drawn(screen: &atomos_testkit::screen::Picture) -> Vec<usize> {
    let mut rows = screen.console_rows();
    rows.truncate(
        rows.iter()
            .rposition(|&cells| cells > 0)
            .map_or(0, |last| last + 1),
    );
    rows
}

/// The screen of `machine` once its console shows the mode's words as
/// `said` ([`the_mode_s_words`]): most of it a console's black, and the
/// words line for line -- each line of the console they take lit in as
/// many cells as it has characters, one beneath the other -- which a
/// console showing its cursor alone, the firmware's logo, or a text a
/// character short is not. Each reading of its lines is said as it
/// changes.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_words_on_the_screen(machine: &Machine, said: &str) -> atomos_testkit::screen::Picture {
    let words = the_mode_s_words(said);
    let read = std::cell::RefCell::new(Vec::new());
    let screen = acceptance::desktop::first_screen_that(
        machine,
        "the mode's words on the screen's console, line for line",
        |screen| {
            let rows = lines_drawn(screen);
            if *read.borrow() != rows {
                eprintln!("the screen's console, cells lit line by line: {rows:?}");
                *read.borrow_mut() = rows;
            }
            screen.share_of([0, 0, 0], 0) > 0.5 && screen.shows_on_its_console(&words)
        },
    );
    eprintln!(
        "the mode's words, cells lit line by line: {:?}, shown; the screen {:.4} black",
        atomos_testkit::screen::console_rows_of(&words, screen.width),
        screen.share_of([0, 0, 0], 0)
    );
    screen
}

/// The test's mount and its requirement by `local-fs.target`, laid over the
/// root at boot.
fn a_broken_mount() -> Vec<Laid> {
    vec![
        Laid::file(
            BROKEN,
            0o644,
            format!(
                "[Unit]\nDescription={DESCRIBED}\n\n[Mount]\nWhat=none\nWhere=/broken\n\
                 Type=atomosnone\n"
            )
            .into_bytes(),
        )
        .expect("a place"),
        Laid::link(
            "/etc/systemd/system/local-fs.target.requires/broken.mount",
            BROKEN,
        )
        .expect("a place"),
    ]
}

/// The bounded fixture built in `at` for a test, its key the test's: the
/// machine's file.
fn the_bounded_machine_built(at: &Path) -> PathBuf {
    let configuration = acceptance::vm::changed_in_its_project(
        at,
        acceptance::login::BOUNDED_CONFIGURATION,
        |fixture| {
            crate::common::fixtures::edited(
                &fixture,
                acceptance::login::EXAMPLE_KEY,
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
            )
        },
    );
    signing_keys(&at.join("keys"));
    built(at, &configuration.display().to_string(), true, None);
    its_raw_disk(at);
    configuration
}

/// The machine of `at`'s disk started in `workspace`, with a screen.
fn started_with_a_screen(at: &Path, workspace: &Path) -> Machine {
    std::fs::create_dir_all(workspace).expect("a directory for the machine");
    Machine::start(
        &enrolled_firmware(&at.join("keys"), workspace),
        workspace,
        &machine::Machine {
            disks: vec![booted_from(&started_from(at))],
            display: machine::Display::Vga,
            ..described(workspace)
        },
    )
}

/// How many times `said` holds `marker`, in its words.
fn times(said: &str, marker: &str) -> usize {
    plain(said).matches(marker).count()
}

/// What the machine said in emergency mode, once it said all of it: held
/// to its words -- the version, what failed and the step, what it does,
/// no login and no shell, every console it said it on opened.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn said_in_emergency_mode(machine: &Machine) -> String {
    let said = plain(&machine.until(&[VERSION, STEP, WAITS], Timeout::Boot.duration()));
    eprintln!("emergency mode:\n{}", tail(&said));
    for refused in [
        SYSTEMD_S,
        "root account is locked",
        "Give root password",
        "login:",
        "nothing is said on",
    ] {
        assert!(
            !said.contains(refused),
            "{refused:?} was said in emergency mode:\n{}",
            tail(&said)
        );
    }
    // The mode's own version line, which PID 1's at the start does not
    // stand in for: the line before what failed.
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    assert!(
        lines.windows(2).any(|pair| matches!(
            pair,
            [version, cannot] if version.contains(VERSION)
                && version.ends_with(", as its image says")
                && the_sentence(cannot)
        )),
        "no version in the form of a good start before what failed:\n{}",
        tail(&said)
    );
    said
}

/// Enter pressed on `machine`'s serial line in emergency mode, said
/// `before`: the start is tried again -- the target isolated, the mount
/// tried and failed again, its failure in the journal -- and the mode,
/// entered again, says it again, on the serial line and on the screen,
/// which changes from `screen`. What was said by then.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn enter_tried_again(
    machine: &Machine,
    before: &str,
    screen: &atomos_testkit::screen::Picture,
) -> String {
    let failed_before = times(before, FAILED_TO_MOUNT);
    assert!(failed_before >= 1, "{}", tail(before));
    machine.type_line("");
    let again = plain(&machine.waiting_for(
        "the start tried again and emergency mode entered again",
        Timeout::Boot.duration(),
        |said| times(said, WAITS) >= 2,
    ));
    eprintln!("after Enter:\n{}", tail(&again));
    assert!(
        again.contains(TRIED_AGAIN)
            && sentences(&again) >= 2
            && times(&again, FAILED_TO_MOUNT) > failed_before,
        "Enter did not try the start again:\n{}",
        tail(&again)
    );
    let after = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    assert!(
        after.differing(screen, 0).is_some_and(|pixels| pixels > 0),
        "the screen did not change as the mode said its words again"
    );
    again
}

/// Whether sshd ran in emergency mode, as the journal on the serial line
/// said it: each of its lines.
fn sshd_s_lines(said: &str) -> Vec<&str> {
    said.lines()
        .filter(|line| line.contains("ssh.service") || line.contains("sshd["))
        .collect()
}

/// Verifies: REQ-BOOT-229, REQ-BOOT-175.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_machine_whose_file_systems_do_not_mount_says_what_failed_and_invites_no_login() {
    // Technique: scenario, and the breaker. Oracle: the brief's words --
    // the failed unit's description, the version, the boot menu's step --
    // `atomos_init::emergency`, and systemd-sulogin-shell's own (v257.13,
    // `src/sulogin-shell/sulogin-shell.c`, `print_mode`).
    // The machine with a screen, then the breaker's, once it is let go of.
    let _machines = qemu::declared(Machines::of(1, qemu::MEMORY, machine::Display::Vga));
    let at = workspace();
    let configuration = the_bounded_machine_built(&at);
    laying(&at, &configuration, &a_broken_mount());
    let machine = started_with_a_screen(&at, &at.join("emergency"));
    let first = said_in_emergency_mode(&machine);
    eprintln!(
        "sshd in emergency mode, as the journal said it: {:?}",
        sshd_s_lines(&first)
    );
    // The screen holds what was said there -- the test image's kernel and
    // systemd write to the serial line alone, so the mode's words are what
    // the screen's console shows.
    let screen = the_words_on_the_screen(&machine, &first);
    // Enter, on the serial line: the start is tried again, and the mode
    // says it again -- on the screen too, where nothing but the mode writes.
    let again = enter_tried_again(&machine, &first, &screen);
    eprintln!(
        "sshd after the start tried again, as the journal said it: {:?}",
        sshd_s_lines(&again)
    );
    drop(machine);

    // Breaker: the drop-in taken away -- laid over as nothing -- and the
    // mode is systemd's own again, which invites a login.
    let mut laid = a_broken_mount();
    laid.push(Laid::link(MESSAGE, "/dev/null").expect("a place"));
    laying(&at, &configuration, &laid);
    let breaker = started_with_a_screen(&at, &at.join("breaker"));
    let said = plain(&breaker.until(&[SYSTEMD_S], Timeout::Boot.duration()));
    eprintln!("without the drop-in:\n{}", tail(&said));
    assert!(!said.contains(WAITS), "{}", tail(&said));
}

/// Verifies: REQ-BOOT-229, REQ-BOOT-175.
#[test]
fn a_desktop_machine_s_emergency_mode_is_said_on_its_screen() {
    // Technique: scenario. Oracle: decision 0269 point 3 -- no failure
    // leaves the firmware's logo standing: the consoles put on the screen
    // before the mode says anything -- and the brief's words, on the
    // screen in as many lines and characters of its console as they take
    // at the least (clarity round 49, N49-2: a screen mostly black and not
    // wholly, which its cursor alone makes, stood for them before).
    let _machines = qemu::declared(Machines::of(
        1,
        acceptance::desktop::MEMORY,
        machine::Display::Vga,
    ));
    let at = workspace();
    acceptance::desktop::a_desktop_built_laying(&at, ("", ""), (&a_broken_mount(), false));
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: vec![booted_from(&started_from(&at))],
            display: machine::Display::Vga,
            ..acceptance::desktop::its_hardware(&at, user_network())
        },
    );
    let said = said_in_emergency_mode(&machine);
    assert!(
        said.contains("atomos-init: every console is on the screen"),
        "the consoles were not put on the screen:\n{}",
        tail(&said)
    );
    let screen = the_words_on_the_screen(&machine, &said);
    // What the screen shows is the mode's: Enter changes it.
    enter_tried_again(&machine, &said, &screen);
    drop(machine);
}
