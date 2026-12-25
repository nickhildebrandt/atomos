// SPDX-License-Identifier: Apache-2.0

//! The location service's settings, `/etc/atomos/location`, as
//! `atomos-location` reads them at its start (§7: every parser boundary;
//! decision 0201): the service positions are looked up with and its HTTPS
//! address, and the units that may call -- never where the project says the
//! machine stands (decision 0201's amendment of 2026-12-22).
//!
//! What reads is written again and reads back as itself; a line that would
//! place the machine, `site` or `zone`, never reads.

use atomos_location::settings::Settings;

/// One run: read the input as the settings.
fn exercise(data: &[u8]) {
    let Ok(settings) = Settings::read(data) else {
        return;
    };
    let text = String::from_utf8_lossy(data);
    assert!(
        !text
            .lines()
            .any(|line| matches!(line.split(' ').next(), Some("site" | "zone")))
    );
    let written = settings.written().expect("settings read are written");
    assert_eq!(Settings::read(written.as_bytes()), Ok(settings));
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
        eprintln!("read_location_settings: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
