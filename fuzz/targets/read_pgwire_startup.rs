// SPDX-License-Identifier: Apache-2.0

//! A client's first packet as the pooler reads it (decision 0158, §7: every
//! parser boundary): a startup message, a cancel request, or a request for
//! TLS or GSSAPI. Whatever the bytes are, the reader refuses them or reads a
//! packet whose written form is exactly the input -- never a crash -- and
//! the length it says before the packet is whole agrees with the packet.
//!
//! Checksums: none.

use atomos_pgwire::startup::{self, Packet};

/// One run: read the packet, and write back what is read.
fn exercise(data: &[u8]) {
    if let Ok(Some(length)) = startup::length(data) {
        assert!(length <= startup::LONGEST);
    }
    let Ok(packet) = startup::read(data) else {
        return;
    };
    let written = match &packet {
        Packet::Startup(read) => {
            assert!(
                read.version
                    .negotiated()
                    .is_none_or(|version| version <= read.version)
            );
            startup::write(read)
        }
        Packet::Cancel(cancel) => startup::write_cancel(cancel),
        Packet::Tls => startup::write_tls(),
        Packet::Gssapi => return,
    };
    assert_eq!(written, data);
    assert_eq!(startup::length(data), Ok(Some(data.len())));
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
        eprintln!("read_pgwire_startup: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
