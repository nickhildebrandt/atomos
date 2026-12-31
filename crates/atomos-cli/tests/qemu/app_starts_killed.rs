// SPDX-License-Identifier: Apache-2.0

//! A run of the hardware harness's app-starts killed in the middle of its
//! measurement, on a person's desktop session booted under QEMU: nothing
//! is left in tracefs that keeps the next claim from measuring (decision
//! 0263).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::desktop::{DesktopMachine, a_desktop_machine};
use crate::acceptance::desktop_served::served_as_watched;

#[test]
fn a_killed_app_starts_run_s_tracing_is_taken_away_and_the_next_claims_measure() {
    // Decision 0263's amendment: the hardware harness's app-starts, killed
    // by SIGKILL once an app it opened through the person's dock showed its
    // window, in a unit as the laptop's controller starts it and with none;
    // its instance and probes in tracefs taken away by the unit's stop and
    // by the next claim, whose recording is then set up; app-starts after
    // it opening every app by the dock and counting its starts; and
    // app-searches opening an app by its name through the search
    // (acceptance::app_starts_killed says how it is read).
    let _machines = qemu::declared(Machines::of(
        1,
        acceptance::desktop::MEMORY,
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let DesktopMachine {
        mut machine,
        port,
        key,
        ..
    } = a_desktop_machine(&at).session();
    let _ = served_as_watched(machine.watched());
    acceptance::app_starts_killed::a_killed_run_s_tracing_is_taken_away_and_the_next_claims_measure(
        &machine,
        port,
        (&key, &at.join("keys/ssh-root")),
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
