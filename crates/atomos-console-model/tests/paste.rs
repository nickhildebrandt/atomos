// SPDX-License-Identifier: GPL-3.0-or-later

//! A paste that runs a command with root's rights as it lands is shown
//! first.

use atomos_console_model::paste::asks;

#[test]
fn a_paste_of_sudo_and_a_line_break_asks() {
    assert!(asks("sudo rm -rf /var/cache/apt\n"));
    assert!(asks("echo hi\nsudo reboot"));
    // Upstream's substring test, kept: asking too often costs a click.
    assert!(asks("sudoku\n"));
}

#[test]
fn any_other_paste_lands_as_it_is() {
    assert!(
        !asks("sudo apt update"),
        "no line break: nothing runs on its own"
    );
    assert!(!asks("ls -l\ncd /tmp\n"), "no sudo");
    assert!(!asks(""));
}
