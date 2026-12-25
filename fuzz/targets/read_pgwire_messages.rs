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
        eprintln!("read_pgwire_messages: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
