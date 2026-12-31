// SPDX-License-Identifier: Apache-2.0

//! The compositor in the protected dialog's trusted base (decision 0297,
//! point 2) on a desktop machine: its environment told whole, a crash of it
//! leaving no core, and a panic's evidence kept.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::booted::{it_handed_over, nothing_failed_to_start};
use crate::acceptance::desktop::DesktopMachine;
use crate::acceptance::desktop_trusted::{
    a_crash_of_the_compositor_leaves_no_core,
    a_panic_under_the_compositor_s_unit_is_kept_in_the_journal, a_stand_in_that_panics,
    the_compositor_is_told_its_environment_whole,
};

/// Verifies: REQ-COMPOSITOR-22, REQ-SEC-141. Technique: scenario,
/// fault-injection. Oracle: specification -- `COMPOSITOR_TOLD` and
/// `COMPOSITOR_OWN`, the kernel's core dump (core(5): a pipe's helper
/// started for every dump), and systemd's word on how a run ended.
#[test]
fn a_desktop_s_compositor_is_told_its_environment_whole_and_its_crash_leaves_no_core() {
    // Decision 0297, point 2 (roadmap M22.228): the compositor, which sees
    // every key typed into the protected dialog, is in the dialog's
    // trusted base. Its environment, read by root from its process, is
    // exactly what its manager tells it and its unit says, none of the
    // person's -- at its first start, and once more started again by its
    // unit with its stored descriptor handed back; root's `SIGABRT` leaves
    // no core of its memory, the kernel starting no dump's helper for it
    // where it starts one for a shell of root's, its unit starting it again
    // (`SIGABRT`: a sent `SIGSEGV` Rust's standard library catches once);
    // and a program that panics under the same unit -- a stand-in, as the
    // compositor panics at no input -- leaves its panic's line, place and
    // message in the journal.
    let _machines = qemu::declared(Machines::of(
        1,
        acceptance::desktop::MEMORY,
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let laid = [a_stand_in_that_panics(&at)];
    let DesktopMachine {
        mut machine,
        port,
        told,
        ..
    } = acceptance::desktop::a_desktop_machine_laying(&at, &laid).session();
    let said = plain(told.said());
    it_handed_over(&said);
    nothing_failed_to_start(&said, &machine);
    let root = at.join("keys/ssh-root");
    the_compositor_is_told_its_environment_whole(port, &root, false);
    a_crash_of_the_compositor_leaves_no_core(&machine, port, &root);
    the_compositor_is_told_its_environment_whole(port, &root, true);
    a_panic_under_the_compositor_s_unit_is_kept_in_the_journal(port, &root);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}
