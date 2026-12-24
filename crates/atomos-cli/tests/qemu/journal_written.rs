// SPDX-License-Identifier: Apache-2.0

//! The journal a machine wrote on its port (docs/boot/testd.md, "Its
//! journal, as it is written"), held to the last start the test ran until,
//! as the test of a machine started without its settings asks it.

use std::path::Path;

use crate::acceptance::booted::tail;

/// What systemd says as it starts the unit that writes the journal on the
/// machine's port ([`its_journal_came_out_of_its_last_start`]): its kernel
/// log's line, never the status line, which it cuts short.
const JOURNAL_WRITER_STARTED: &str = "systemd[1]: Started atomos-test-journal.service ";

/// The journal the machine of the workspace `at` wrote on its port
/// (docs/boot/testd.md, "Its journal, as it is written"): in journald's
/// export format, the entries of its last start -- the one the test ran
/// until, appended by QEMU after those of every start before it that
/// reached its file systems --, with the fields the console's forwarded
/// lines leave out, and the unit that writes it started by the port's
/// appearance. Oracle: the export format, an entry its text fields,
/// `NAME=value` a line, `__CURSOR=` the first, its boot `_BOOT_ID=`, an
/// empty line after it; and the entry systemd writes as it starts a unit,
/// `UNIT=` its name. `said`, what its console said in that start, says it
/// started the journal's writer.
pub(super) fn its_journal_came_out_of_its_last_start(at: &Path, said: &str) {
    assert!(
        said.contains(JOURNAL_WRITER_STARTED),
        "the start after the sealing never started its journal's writer:\n{}",
        tail(said)
    );
    let path = at.join(atomos_testkit::qemu::JOURNAL);
    let written = std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    let written = String::from_utf8_lossy(&written);
    // Each entry's lines, from its cursor on.
    let mut entries: Vec<Vec<&str>> = Vec::new();
    for line in written.lines() {
        match entries.last_mut() {
            Some(entry) if !line.starts_with("__CURSOR=") => entry.push(line),
            _ => entries.push(vec![line]),
        }
    }
    let boot_of = |entry: &[&str]| {
        entry
            .iter()
            .find_map(|line| line.strip_prefix("_BOOT_ID="))
            .map(str::to_owned)
    };
    let last = entries
        .iter()
        .rev()
        .find_map(|entry| boot_of(entry))
        .unwrap_or_else(|| panic!("no entry of a start in {}", path.display()));
    let its_own: Vec<&Vec<&str>> = entries
        .iter()
        .filter(|entry| boot_of(entry).as_deref() == Some(last.as_str()))
        .collect();
    for field in [
        "__CURSOR=",
        "_PID=",
        "_SYSTEMD_UNIT=atomos-testd.service",
        "UNIT=atomos-test-journal.service",
    ] {
        assert!(
            its_own
                .iter()
                .any(|entry| entry.iter().any(|line| line.starts_with(field))),
            "no entry of the start {last} with {field} in {}",
            path.display()
        );
    }
}
