// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-1, REQ-BACKUP-7, REQ-BACKUP-184, REQ-BACKUP-188.
//! Technique: syntax. Oracle: relation.
//!
//! A request to the backup's endpoint (Q-454), the first line a client
//! writes once the handshake is made, from whoever holds a key the endpoint
//! admits (section 7: every parser boundary): read or refused, never a
//! panic; a request read written again as the very line it was read from
//! -- the grammar has one writing of each -- and read back as itself; a
//! refusal said in words; and every scope's admission of it judged without
//! a panic, a resumption admitted in a copy's scope at another site alone
//! (REQ-BACKUP-186), and asked by the remainder of a send alone, never a
//! token (REQ-BACKUP-184). Its seeds are each request, a volume's send, a
//! resumption whole and incremental, a GUID of zero in a send and in a
//! resumption and a request the endpoint does not answer; whoever sends it
//! is the hub, a copy at another site, or a machine fetching its own
//! backups back.
//!
//! Checksums: none.

use atomos_backup_endpoint_interface::{Request, Scope};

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
