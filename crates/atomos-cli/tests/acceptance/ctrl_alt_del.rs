// SPDX-License-Identifier: Apache-2.0

//! Ctrl-Alt-Del at a machine's console ends no run (D-20261229-2358-3;
//! REQ-POWER-25): pressed once, or more than seven times within two
//! seconds, as a person or a remote console's "send Ctrl-Alt-Del" presses
//! it. The kernel hands the chord to the machine's first process: systemd
//! answers it by starting `ctrl-alt-del.target`, which every image masks,
//! and a burst of it by `CtrlAltDelBurstAction=`, which every image says
//! `none` of (`atomos_config::expectations::CTRL_ALT_DEL_MANAGER_SAYS`); in
//! the initramfs `atomos-init` has the kernel hand it the chord as its
//! first act, and ignores it. What a test presses and what it reads of each
//! press, the one way for every test that presses it.

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

/// Ctrl-Alt-Del, as QEMU names its keys: held down in this order, and let
/// go the other way round ([`ctrl_alt_del_pressed`]).
pub(crate) const CTRL_ALT_DEL: &[&str] = &["ctrl", "alt", "delete"];

/// How many presses make a burst: more than the seven within two seconds
/// systemd takes one by one (`CtrlAltDelBurstAction=`,
/// systemd-system.conf(5)).
pub(crate) const BURST: usize = 8;

/// How many presses within two seconds systemd takes one by one where a
/// burst has an action -- the rest are the burst's (`manager.c`,
/// `manager_handle_ctrl_alt_del()`, at v257.13: a rate limit of seven in two
/// seconds). Where its action is `none`, as on every image, it takes every
/// press one by one, each refused by the target's mask.
pub(crate) const TAKEN_ONE_BY_ONE: usize = BURST - 1;

/// What systemd 257 says as a burst's action is taken: `Ctrl-Alt-Del was
/// pressed more than 7 times within 2s, rebooting immediately.`
pub(crate) const BURST_TAKEN: &str = "Ctrl-Alt-Del was pressed more than 7 times within 2s";

/// What systemd 257 says of a press it takes while `ctrl-alt-del.target`
/// is masked, at the journal's warning level: `Failed to enqueue
/// ctrl-alt-del.target job: Unit ctrl-alt-del.target is masked.`
pub(crate) const TARGET_MASKED: &str = "Unit ctrl-alt-del.target is masked";

/// What root asks the machine for systemd's own lines of this boot, the
/// journal's every line written first: where [`refused_in_the_journal`]
/// counts presses systemd heard, whatever the console shows of them -- a
/// desktop's console shows nothing of systemd.
pub(crate) const SYSTEMD_S_JOURNAL: &str = "journalctl --sync && journalctl -q -b -o cat _PID=1";

/// How many presses systemd refused, as `journal` -- what
/// [`SYSTEMD_S_JOURNAL`] answers -- says it.
pub(crate) fn refused_in_the_journal(journal: &str) -> usize {
    journal.matches(TARGET_MASKED).count()
}

/// What root asks the machine for the id of its boot: one for each start.
pub(crate) const BOOT_ID: &str = "cat /proc/sys/kernel/random/boot_id";

/// Where a unit's file of the machine's own lies, its masks among them.
const SYSTEM_UNITS: &str = "/etc/systemd/system";

/// The claim a test image that lays the chord back ([`the_chord_laid_back`])
/// fails, named with why it is excused: the coordinator's note of
/// 2026-12-31 20:4x on ctrlaltdel's second review, decision 1 (a), for the
/// tests that stop a machine while its pool is created and those alone --
/// logind does not watch the power button yet, and a press would be lost.
pub(crate) const CHORD_LAID_BACK: (&str, &str) = (
    "hardening:unit_masked/ctrl-alt-del.target",
    "the test lays Ctrl-Alt-Del back to stop the machine while its pool is created -- a \
     reboot systemd starts from inside, which the power button, unheard before logind runs, \
     cannot ask then (the coordinator's note of 2026-12-31 20:4x on ctrlaltdel's second \
     review, decision 1 (a))",
);

/// What a test image lays over its root at boot to have Ctrl-Alt-Del
/// restart the machine again, for a test that stops a machine by it while
/// its pool is created: `ctrl-alt-del.target` -- masked on every image --
/// a name of `reboot.target` again, as systemd's own is. The one way a test
/// lays it, beside the claim it fails ([`CHORD_LAID_BACK`]); no image that
/// ships has it.
///
/// # Panics
///
/// Where the place is not one (it is).
pub(crate) fn the_chord_laid_back() -> Vec<atomos_test_image::fitting::Laid> {
    vec![
        atomos_test_image::fitting::Laid::link(
            &format!("{SYSTEM_UNITS}/ctrl-alt-del.target"),
            "/usr/lib/systemd/system/reboot.target",
        )
        .expect("a place of the root's"),
    ]
}

/// Ctrl-Alt-Del pressed `times` on `machine`, as
/// [`atomos_testkit::screen::chord_pressed`] presses a chord: each key of
/// [`CTRL_ALT_DEL`] held down in turn and let go the other way round,
/// the presses of one call paced so that each reaches the machine's first
/// process alone and [`BURST`] of them lie well within two seconds -- two
/// calls in a row are not paced from one to the other. Once this returns,
/// every press is in the machine.
///
/// # Panics
///
/// Where QEMU cannot be asked.
pub(crate) fn ctrl_alt_del_pressed(machine: &Machine, times: usize) {
    let mut qmp = machine
        .monitor()
        .unwrap_or_else(|why| panic!("QMP, to press Ctrl-Alt-Del: {why}"));
    atomos_testkit::screen::chord_pressed(&mut qmp, CTRL_ALT_DEL, times)
        .unwrap_or_else(|why| panic!("pressing Ctrl-Alt-Del {times} times: {why}"));
}

/// How many presses systemd refused, as `text` -- a console's, raw or
/// plain, read whole -- says it.
pub(crate) fn refused_in(text: &str) -> usize {
    plain(text).matches(TARGET_MASKED).count()
}

/// How many presses systemd refused, as `machine`'s console says it after
/// its byte `from` -- an offset into what [`Machine::said`] holds, the raw
/// console, read from there and never from a plain copy, which is shorter.
pub(crate) fn refused_after(machine: &Machine, from: usize) -> usize {
    refused_in(said_after(&machine.said(), from))
}

/// What the raw console `said` holds after its byte `from`.
fn said_after(said: &str, from: usize) -> &str {
    said.get(from..).unwrap_or_default()
}

/// What `machine` says after its byte `from` once systemd said it refused
/// `count` presses, each by the target's mask -- waited for on its
/// console, as each line comes.
///
/// # Panics
///
/// Where it does not say so within a boot's time.
#[track_caller]
pub(crate) fn refused_at_the_console(machine: &Machine, from: usize, count: usize) -> String {
    let said = machine.waiting_for(
        &format!("{count} presses of Ctrl-Alt-Del refused by its target's mask"),
        Timeout::Boot.duration(),
        |said| refused_in(said_after(said, from)) >= count,
    );
    plain(said_after(&said, from))
}
