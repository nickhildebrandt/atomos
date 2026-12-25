// SPDX-License-Identifier: Apache-2.0

//! The pooler's engine driven by whatever its clients and servers send
//! (decision 0158, §7: every parser boundary -- the engine reads both
//! sides' bytes). The input is a script of events: a client starting,
//! sending bytes or leaving; a connection opened, sending bytes, failing or
//! closing. Whatever the script is, the engine never crashes, and it never
//! asks to write to a connection or a client it has forgotten.
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_pgwire::startup::{CancelKey, Startup, Version};
use atomos_pooler::engine::{Action, Engine, Limits, PoolKey, ServerId, SessionId};

/// The pool every client is served from.
fn pool() -> PoolKey {
    PoolKey {
        role: "app".to_owned(),
        database: "app".to_owned(),
    }
}

/// One run: each event of the script, and every action it leads to.
fn exercise(data: &[u8]) {
    let mut engine = Engine::new(Limits {
        connections: 2,
        message: 1 << 16,
        statements: 4,
        pending: 1 << 12,
    });
    let key = CancelKey::new(&[1; 32]).unwrap_or_else(|| unreachable!("a key of 32 bytes"));
    let mut clients: BTreeSet<SessionId> = BTreeSet::new();
    let mut servers: BTreeSet<ServerId> = BTreeSet::new();
    let mut asked = 0_u64;
    let mut rest = data;
    while let [event, which, length, tail @ ..] = rest {
        let length = usize::from(*length).min(tail.len());
        let (bytes, after) = tail.split_at(length);
        rest = after;
        let session = SessionId(u64::from(which % 4));
        let server = ServerId(u64::from(which % 3) + 1);
        match event % 6 {
            // The caller numbers a session afresh: an id in use is not
            // started again.
            0 if clients.contains(&session) => {}
            0 => {
                // A setting, or the client encoding, which the engine takes
                // where a UTF-8 database reads it as UTF-8.
                let name = if which % 3 == 2 {
                    "client_encoding"
                } else {
                    "application_name"
                };
                let startup = Startup {
                    version: if which % 2 == 0 {
                        Version::V3_0
                    } else {
                        Version::V3_2
                    },
                    parameters: vec![(
                        name.to_owned(),
                        String::from_utf8_lossy(bytes).into_owned(),
                    )],
                };
                engine.client_started(session, pool(), &startup, 1, &key);
                clients.insert(session);
            }
            1 => engine.client_bytes(session, bytes),
            2 => {
                engine.client_closed(session);
                clients.remove(&session);
            }
            3 => engine.server_bytes(server, bytes),
            4 => engine.server_closed(server),
            _ => engine.server_failed(&pool()),
        }
        while let Some(action) = engine.next_action() {
            match action {
                Action::ToClient(id, _) => assert!(clients.contains(&id)),
                Action::ToServer(id, _) => assert!(servers.contains(&id)),
                Action::Open(key) => {
                    asked += 1;
                    let opened = ServerId(asked);
                    servers.insert(opened);
                    let reported = vec![
                        (b"client_encoding".to_vec(), b"UTF8".to_vec()),
                        (b"server_encoding".to_vec(), b"UTF8".to_vec()),
                        (b"standard_conforming_strings".to_vec(), b"on".to_vec()),
                    ];
                    engine.server_opened(opened, &key, reported);
                }
                Action::CloseServer(id) => {
                    servers.remove(&id);
                }
                Action::CloseClient(id) => {
                    clients.remove(&id);
                }
            }
        }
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
        eprintln!("drive_pooler_engine: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
