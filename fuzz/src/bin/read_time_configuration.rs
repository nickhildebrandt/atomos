// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-176. Technique: fuzz. Oracle: relation.
//!
//! The file the build writes for the time service, `/etc/atomos/time.yaml`,
//! as the service reads it (decision 0207).
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
