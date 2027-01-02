// SPDX-License-Identifier: Apache-2.0

//! The location service's settings, `/etc/atomos/location`, as
//! `atomos-location` reads them at its start (§7: every parser boundary;
//! decision 0201): the service positions are looked up with and its HTTPS
//! address, and the units that may call -- never where the project says the
//! machine stands (decision 0201's amendment of 2026-12-22).
//!
//! What reads is written again and reads back as itself; a line that would
//! place the machine, `site` or `zone`, never reads, and nothing reads that
//! names no lookup service -- no project chooses that nobody is asked
//! (decision 0274, D-20261222-2231).
//!
//! The settings come from the build, which writes them, or from whoever
//! can change the image.
//!
//! Checksums: none.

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
    assert!(text.lines().any(|line| line.starts_with("service ")));
    assert!(text.lines().any(|line| line.starts_with("url ")));
    let written = settings.written().expect("settings read are written");
    assert_eq!(Settings::read(written.as_bytes()), Ok(settings));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
