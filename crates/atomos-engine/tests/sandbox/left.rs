// SPDX-License-Identifier: Apache-2.0

//! What a program leaves running when it ends: it ends with it, and is
//! said, by its command line, as a finding of the build; a child that is
//! ending as its program ends is none (REQ-PERM-192).

use std::path::Path;

use super::{Ran as _, path_only, sandbox_in, shell, with_a_shell};

/// Verifies: REQ-PERM-192. Technique: state-transition -- started, ended
/// with a child alive, ended -- twenty times over. Oracle: the child's
/// process is gone when the second program looks, and each run adds one
/// finding that names the first and it: a process that truly stays is
/// found every time.
///
/// The child is a shell that says its process ID through one FIFO and
/// waits on a second no one writes, its builtins making no process: the
/// first program ends after its child has said so.
pub(super) fn left_running_ends_with_it(work: &Path) {
    let sandbox = sandbox_in(work);
    for run in 1..=20 {
        let mut commands = shell(
            "busybox mkfifo /there /held
             busybox sh -c 'echo $$ > /there; read held < /held' &
             read there < /there
             echo \"$there\" > /child",
        );
        commands.extend(shell(
            "busybox rm /there /held; child=$(busybox cat /child)
             test -n \"$child\" && test ! -e \"/proc/$child\" && echo gone > /left",
        ));
        let produced = sandbox
            .ran(with_a_shell(), &commands, &path_only())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            produced.read("/left").expect("written"),
            b"gone\n",
            "run {run}: the second program found the first's child ended"
        );
        let left = sandbox.left_running();
        assert_eq!(left.len(), run, "{left:?}");
        let last = &left[run - 1];
        assert!(
            last.starts_with("/usr/bin/busybox left ")
                && last.contains("read held < /held")
                && last.ends_with(" running, which ended with it"),
            "{left:?}"
        );
    }
}

/// Verifies: REQ-PERM-192. Technique: state-transition, twenty times -- a
/// program that ends as its short-lived children end, some still running,
/// some ending, some ended. Oracle: proc(5) -- a child that is ending has
/// given its command line back and is no finding; one still running is said
/// by its command line, never by a bare or empty name.
pub(super) fn ending_children_are_no_finding(work: &Path) {
    let sandbox = sandbox_in(work);
    for _ in 0..20 {
        sandbox
            .ran(
                with_a_shell(),
                &shell("busybox true & busybox true & busybox true & busybox true &"),
                &path_only(),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    // A child is said by the command line it runs, or, forked and not yet
    // made over, by its shell's, the shell's path first as it was started:
    // between quotes, as one value on the line.
    let left = sandbox.left_running();
    assert!(
        left.iter().all(|said| {
            said.strip_prefix("/usr/bin/busybox left ")
                .and_then(|said| said.strip_suffix(" running, which ended with it"))
                .and_then(|child| child.strip_prefix('"')?.strip_suffix('"'))
                .is_some_and(|child| {
                    child == "busybox true" || child.starts_with("/usr/bin/busybox sh -c ")
                })
        }),
        "{left:?}"
    );
}
