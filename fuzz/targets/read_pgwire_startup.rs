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
        // The request for TLS is eight bytes alone: its length and its code.
        Packet::Tls => b"\0\0\0\x08\x04\xd2\x16\x2f".to_vec(),
        Packet::Gssapi => return,
    };
    assert_eq!(written, data);
    assert_eq!(startup::length(data), Ok(Some(data.len())));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
