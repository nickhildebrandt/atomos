// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-182, REQ-BACKUP-7. Technique: syntax. Oracle:
//! relation.
//!
//! The scope a key's `authorized_keys` line forces on the backup's endpoint
//! (Q-454, decision 0127), as the endpoint is started with it: `own`,
//! `returned <machine>`, `copy <volume> [other-site]` or `hub <volume>`
//! (section 7: every
//! parser boundary). Read or refused, never a panic; a scope read written
//! again as the very words, and read back as itself; a refusal said in
//! words.

use atomos_config::schema::backup::Scope;

/// One run: the input read as a scope.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match Scope::read(&text) {
        Ok(scope) => {
            let written = scope.line();
            assert_eq!(written, text, "a scope is written as it was read");
            assert_eq!(Scope::read(&written), Ok(scope));
        }
        Err(refusal) => assert!(!refusal.to_string().is_empty()),
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_backup_scope: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
