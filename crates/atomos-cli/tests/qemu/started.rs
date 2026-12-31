// SPDX-License-Identifier: Apache-2.0

//! The desktop's start suites (roadmap M22.32, its first part;
//! desktop-quality SP-5, SP-7, SE-3, ST-5): an app crashed a hundred times
//! leaving the compositor as it was, a gate; and every app of the kit
//! started warm and cold by D-Bus activation, measured on a quiet machine
//! -- its processor time to its first frame against its last figure, the
//! wall clock, its launch and the starts under load -- a measurement,
//! ignored by the stages: a speed bound judged in QEMU is liveness only
//! (measurement 0380). The suites themselves are
//! [`crate::acceptance::starts`].

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::desktop::{self, DesktopMachine, a_desktop_machine};
use crate::acceptance::starts;

/// The desktop's one machine, as `a_desktop_machine` starts it: its
/// hardware, on a VGA card.
fn the_desktop_on_its_screen() -> Machines {
    Machines::of(1, desktop::MEMORY, Display::OF_A_MACHINE)
}

/// Verifies: M22.32 (desktop-quality ST-5). Technique: state transition --
/// an app started and crashed a hundred times; a breaker. Oracle:
/// specification -- ST-5: after each crash the compositor's descriptors
/// within two of after the first and its proportional set size within a
/// MiB; three clients held found as a leak.
#[test]
fn a_hundred_crashes_of_an_app_leave_the_compositor_holding_what_it_held() {
    // ST-5: the first app killed a hundred times once its window is
    // presented, the compositor holding after each crash what it held after
    // the first, within two descriptors and a MiB, read after a dispatch of
    // its own that followed the crash; and three clients held beside it
    // found as a leak by the same reading.
    let _machines = qemu::declared(the_desktop_on_its_screen());
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    starts::a_hundred_crashes_leave_the_compositor_as_it_was(&machine, port, (&key, &root), &at);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

#[test]
#[ignore = "a measurement: run it with --ignored when the apps' starts are in question, on a build VM reserved for it, never the release lane's (measurement 0380)"]
fn the_desktop_s_apps_starts_measured_warm_cold_and_under_load() {
    // Measurement 0380 (CONTRIBUTING §5d rule 45): what a person waits for
    // an app -- from its spawn to its first frame's presentation, and from
    // the launcher's execve to the app's -- beside its processor time, warm
    // and cold, fifteen quiet runs each, against its last figure; the
    // breaker's processor time against the first app's; and SP-7's starts
    // under two workers a processor in the system's services, the person's
    // background and another app's unit, against the quiet median.
    let _machines = qemu::declared(the_desktop_on_its_screen());
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    starts::the_app_starts_measured(&machine, port, (&key, &root));
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
