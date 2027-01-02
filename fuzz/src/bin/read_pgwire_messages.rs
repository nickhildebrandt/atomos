// SPDX-License-Identifier: Apache-2.0

//! A stream of PostgreSQL's messages, from a client or from a server, as
//! the pooler cuts and reads them (decision 0158, §7: every parser
//! boundary). Whatever the bytes are, the frames are cut within the bytes
//! and the bound, and each is read as a client's message and as a server's
//! -- refused or read, never a crash; a query read is written back as the
//! same frame.
//!
//! Checksums: none.

use atomos_pgwire::frontend::{self, Message};
use atomos_pgwire::{backend, frame};

/// The longest body taken, small enough that a run stays fast.
const LIMIT: usize = 1 << 16;

/// One run: every frame cut and read both ways.
fn exercise(data: &[u8]) {
    let mut rest = data;
    while let Ok(frame::Next::Whole(cut)) = frame::next(rest, LIMIT) {
        let size = cut.size();
        assert!(size <= rest.len() && cut.body.len() <= LIMIT);
        if let Ok(Message::Query { sql }) = frontend::read(cut.tag, cut.body) {
            assert_eq!(frontend::write_query(sql), rest[..size]);
        }
        let _ = backend::read(cut.tag, cut.body);
        rest = &rest[size..];
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
