// SPDX-License-Identifier: Apache-2.0

//! The hardware harness's program on a machine a QEMU test boots (decision
//! 0263): put there over SSH, as `cargo xtask hardware` puts it on the
//! laptop, and asked a claim whose record it says. The tests that play
//! input through it -- a touchpad's gestures (`gestures`), a mouse's
//! motions through a page's pointer lock (`pointer_lock`) -- share it.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_hardware_harness::record::Record;

use super::login::handed_as;
use super::pooled::as_root;

/// Where the harness's program is put on the machine: a memory file system,
/// emptied at every boot, as `cargo xtask hardware` puts it on the laptop.
pub(crate) const PROGRAM: &str = "/run/atomos-hardware-harness/atomos-hardware-harness";

/// The harness's program, a tool of the table's a machine's test runs --
/// built by the effect stage as the programs it runs, and for measuring in
/// a measured run -- put on the machine reached through `port` by root's
/// `root` key.
pub(crate) fn the_harness_put_on(port: u16, root: &Path) {
    let built = atomos_testkit::measured::program("atomos-hardware-harness");
    let program = std::fs::read(&built).unwrap_or_else(|error| {
        panic!(
            "{} cannot be read: {}",
            built.display(),
            atomos_error::said(&error)
        )
    });
    let (put, said) = handed_as(
        "root",
        port,
        root,
        &format!(
            "install -d -m 0700 /run/atomos-hardware-harness && cat > {PROGRAM} && chmod 0700 {PROGRAM}"
        ),
        &program,
    );
    assert!(
        put,
        "the harness's program was not put on the machine: {said}"
    );
}

/// The claim `asked` -- its word and numbers -- run by the harness's
/// program, put there before, on the machine reached through `port` by
/// root's `root` key: the record it said, said again.
pub(crate) fn the_harness_asked(port: u16, root: &Path, asked: &str) -> Record {
    let said = as_root(port, root, &format!("{PROGRAM} {asked}"));
    let record: Record = said
        .lines()
        .find_map(|line| atomos_json::from_str(line).ok())
        .unwrap_or_else(|| panic!("the harness said no record:\n{said}"));
    println!("{}", record.line());
    record
}
