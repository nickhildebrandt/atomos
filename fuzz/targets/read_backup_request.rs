// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-1, REQ-BACKUP-7. Technique: syntax. Oracle: relation.
//!
//! A request to the backup's endpoint (Q-454), as `SSH_ORIGINAL_COMMAND`
//! carries it from whoever holds a key the endpoint lets in (section 7:
//! every parser boundary): read or refused, never a panic; a request read
//! written again as the very line it was read from -- the grammar has one
//! writing of each -- and read back as itself; a refusal said in words;
//! and every scope's admission of it judged without a panic, a resumption
//! admitted in a copy's scope at another site alone (REQ-BACKUP-186).

use atomos_config::schema::backup::{Request, Scope};

/// One run: the input read as a request.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    match Request::read(&line) {
        Ok(request) => {
            let written = request.line();
            assert_eq!(written, line, "a request is written as it was read");
            assert_eq!(Request::read(&written), Ok(request.clone()));
            for scope in [
                "own",
                "returned files",
                "copy forgejo",
                "copy forgejo other-site",
                "hub forgejo",
            ] {
                let admitted = Scope::read(scope).expect("a scope").admits(&request);
                if let Err(refusal) = &admitted {
                    assert!(!refusal.to_string().is_empty());
                }
                if matches!(request, Request::Resume(_)) {
                    assert_eq!(admitted.is_ok(), scope == "copy forgejo other-site");
                }
            }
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
        eprintln!("read_backup_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
