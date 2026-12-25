// SPDX-License-Identifier: Apache-2.0

//! What a configuration file of systemd's is read with (§7: every parser
//! boundary): `coredump.conf` or one of its drop-ins, as the test daemon reads
//! it for a claim of the kind `systemd-setting` -- comments, sections,
//! continued lines, assignments, and what systemd passes over -- and the
//! value it says one key holds in one section, the last assignment's.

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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("look_up_systemd_setting: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
