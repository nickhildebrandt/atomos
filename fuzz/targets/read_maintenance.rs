// SPDX-License-Identifier: Apache-2.0

//! A machine's `maintenance` as its reader takes it (M9.63, §7: every
//! parser boundary): the text a machine file writes, and the settings'
//! `restart` line the updater reads on the machine. Whatever it is, the
//! reader refuses it or reads windows that, written out again, are the
//! same text -- the one spelling -- and read back as the same windows; and
//! the first opening of what it read lies at or after the moment it is
//! asked from, within a week.

use atomos_maintenance::Maintenance;

/// One run: read the text, and hold what is read to its writer and its
/// arithmetic.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(maintenance) = Maintenance::read(text) {
        let written = maintenance.to_string();
        assert_eq!(written, text);
        assert!(Maintenance::read(&written).is_ok_and(|again| again == maintenance));
        let from = jiff::Timestamp::constant(1_798_761_600, 0);
        let zone = jiff::tz::TimeZone::UTC;
        let opening = maintenance.opening(from, &zone);
        assert!(opening >= from && opening.as_second() - from.as_second() <= 8 * 86_400);
    }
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
        eprintln!("read_maintenance: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
