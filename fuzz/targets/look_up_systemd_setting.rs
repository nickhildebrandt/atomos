// SPDX-License-Identifier: Apache-2.0

//! What a configuration file of systemd's is read with (§7: every parser
//! boundary): `coredump.conf` or one of its drop-ins, as the test daemon reads
//! it for a claim of the kind `systemd-setting` -- comments, sections,
//! continued lines, assignments, and what systemd passes over -- and the
//! value it says one key holds in one section, the last assignment's.
//!
//! Checksums: none.

use atomos_testd::configuration;

/// One run: the first line a section and a key, apart by a tab, the rest a
/// file.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (asked, file) = text.split_once('\n').unwrap_or((text, ""));
    let (section, key) = asked.split_once('\t').unwrap_or((asked, ""));
    let _ = configuration::assigned(file, section, key);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
