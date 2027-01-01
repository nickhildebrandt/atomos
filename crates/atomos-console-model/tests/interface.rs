// SPDX-License-Identifier: GPL-3.0-or-later

//! The host's interface: how the end of a shell reads as a number.

use atomos_console_model::interface::{EXITED, exit_status};

#[test]
fn a_shell_s_end_reads_as_its_shell_would_say_it() {
    assert_eq!(exit_status(EXITED, 0), 0);
    assert_eq!(exit_status(EXITED, 3), 3);
    assert_eq!(exit_status(EXITED, 255), 255);
    // SIGTERM killing (`CLD_KILLED`, 2) and SIGSEGV dumping (`CLD_DUMPED`,
    // 3), as `$?` says them.
    assert_eq!(exit_status(2, 15), 143);
    assert_eq!(exit_status(3, 11), 139);
    // A status no kernel sends is not a panic.
    assert_eq!(exit_status(2, i32::MAX), i32::MAX);
}
