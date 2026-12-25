// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-176. Technique: fuzz. Oracle: relation.
//!
//! The file the build writes for the time service, `/etc/atomos/time.yaml`,
//! as the service reads it (decision 0207).

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_time::configuration::Configuration;
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(configuration) = Configuration::read(text) {
        assert_eq!(
            Configuration::read(&configuration.written()).ok(),
            Some(configuration)
        );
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
        eprintln!("read_time_configuration: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
