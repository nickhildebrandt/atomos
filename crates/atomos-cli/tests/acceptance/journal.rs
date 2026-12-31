// SPDX-License-Identifier: Apache-2.0

//! What a booted desktop machine's journal says of its boot: nothing at
//! `err` or worse from any program, and nothing at `warning` or worse from
//! its sound stack -- PipeWire, its server of PulseAudio's protocol and
//! atomos's own session policy, `atomos-media-policy`, in WirePlumber's
//! place (decision 0332's amendment of 2026-12-29) -- told what the image
//! has (decision 0220): no portal's permission store (decision 0274), and
//! no Bluetooth where the image lays no Bluetooth plugin of PipeWire's.
//!
//! The kernel's own lines are read and printed, not judged: what a guest's
//! kernel says at `err` is its virtual hardware's or its host's -- a stall
//! a loaded build machine causes -- and none of the image's programs'.
//!
//! The whole boot at `warning` and worse, and every line of the sound
//! stack's, are printed under a line that starts with [`READ`].
//!
//! The sound stack's part is its own ([`the_sound_stack_said_no_warning`]),
//! which the media test asks too, on a machine with a sound card: there
//! the policy hosts the card and PipeWire's realtime module runs on the
//! card's nodes, which a machine without one never reaches.

use std::path::Path;

use super::pooled::as_root;

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ journal";

/// PipeWire's programs, as their processes are named (`_COMM`): they
/// write to the journal themselves, with no name of their own.
const SOUND_STACK: [&str; 2] = ["pipewire", "pipewire-pulse"];

/// The session's sound policy's lines: by its own name, which every line it
/// says carries (`SYSLOG_IDENTIFIER`), the last before an end among them
/// (§12d), and by its unit, for what it writes to its stream.
fn the_policy_s_lines() -> String {
    format!(
        "SYSLOG_IDENTIFIER={} + _SYSTEMD_UNIT={}",
        atomos_programs::MEDIA_POLICY.name,
        super::ada_s_policy()
    )
}

/// The ways the image's programs reach the journal: its native protocol,
/// a stream and syslog's socket -- every way but the kernel's.
const PROGRAMS: &str = "_TRANSPORT=journal _TRANSPORT=stdout _TRANSPORT=syslog";

/// The boot of the machine reached through `port` as root by `root`'s key:
/// no program of it said anything at `err` or worse, and its sound stack,
/// running, nothing at `warning` or worse.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_boot_said_no_error_and_its_sound_stack_no_warning(port: u16, root: &Path) {
    let run = |script: &str| as_root(port, root, script);
    let warned = run("journalctl --boot --no-pager --quiet -o short-monotonic --priority=warning");
    println!("{READ}: the boot at warning and worse\n{warned}");
    let errors = run(&format!(
        "journalctl --boot --no-pager --quiet -o verbose --priority=err {PROGRAMS}"
    ));
    assert_eq!(errors, "", "the boot's programs said errors:\n{errors}");
    the_sound_stack_said_no_warning(&run);
}

/// The sound stack of the machine `as_root` runs a script on as root,
/// running since its boot -- PipeWire, and the session's policy, whose
/// start the system's manager says in the journal -- said nothing at
/// `warning` or worse.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_sound_stack_said_no_warning(as_root: &dyn Fn(&str) -> String) {
    let processes: Vec<String> = SOUND_STACK
        .iter()
        .map(|program| format!("_COMM={program}"))
        .collect();
    let lines = format!("{} + {}", processes.join(" "), the_policy_s_lines());
    // The policy's process as the kernel names it: the first 15 bytes of its
    // name (`TASK_COMM_LEN`).
    let policy = atomos_programs::MEDIA_POLICY.name;
    let policy = policy.get(..15).unwrap_or(policy);
    let policy_unit = super::ada_s_policy();
    let stack = as_root(&format!(
        "journalctl --boot --no-pager --quiet -o short-monotonic {lines}; \
         echo '-- started:'; journalctl --boot --no-pager --quiet -o short-monotonic \
         _PID=1 UNIT={policy_unit}; \
         echo '-- running:'; ps -o pid=,comm= -C {},{policy} || true",
        SOUND_STACK.join(",")
    ));
    println!("{READ}: the sound stack, every line\n{stack}");
    // The policy's start is read where it is: the system's manager says it
    // started the unit.
    assert!(
        stack
            .lines()
            .skip_while(|line| *line != "-- started:")
            .any(|line| line.contains(&format!("Started {policy_unit}"))),
        "the system's manager did not say it started {policy_unit}:\n{stack}"
    );
    // PipeWire and the policy run, so that their silence is their own.
    let running: Vec<&str> = stack
        .lines()
        .skip_while(|line| *line != "-- running:")
        .filter_map(|line| line.split_whitespace().nth(1))
        .collect();
    for program in ["pipewire", policy] {
        assert!(
            running.contains(&program),
            "{program} does not run:\n{stack}"
        );
    }
    let stack_warned = as_root(&format!(
        "journalctl --boot --no-pager --quiet -o short-monotonic --priority=warning {lines}"
    ));
    assert_eq!(
        stack_warned, "",
        "the sound stack said warnings:\n{stack_warned}"
    );
}
