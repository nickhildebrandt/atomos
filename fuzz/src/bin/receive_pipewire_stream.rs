// SPDX-License-Identifier: Apache-2.0

//! A PipeWire connection of atomos-pipewire reading a daemon whose every
//! byte is the input (§7: every outermost reader is fuzzed raw, C-FUZZ-2;
//! the study qualityconcept's R6; decision 0332):
//! `atomos_pipewire::connection::Connection` as the session's audio policy
//! and Settings open one, greeting the daemon, reading its registry whole
//! and then every event it sends -- the frames cut from the socket's bytes,
//! their footers, the descriptors a message says it carries, the proxies'
//! states, a ping answered. The connection is greeted on one end of a socket
//! pair through the crate's `harness` (`Connection::greeted_on`), as
//! `Connection::open` greets the socket it connects; the other end, the
//! daemon's, holds the input -- as much of it as the socket takes -- and is
//! then closed for writing. What the client sends is read and dropped beside
//! it, so that no answer waits for room. What is checked, and nothing more:
//! nothing panics.
//!
//! Its seeds are what PipeWire 1.4.2's daemon sent `pw-dump` off its
//! socket (2026-12-28), the user's, the machine's and the modules'
//! authors' names written over with as many letters; and the same cut
//! after its first frames, the daemon's greeting alone.
//!
//! Checksums: none.

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use atomos_pipewire::connection::Connection;
use atomos_pipewire::properties::Properties;

/// How long a step may wait: never long, since the daemon's end is closed
/// for writing before the client starts.
const WITHIN: Duration = Duration::from_secs(1);

/// One run: the input as the daemon's side of a socket pair.
fn exercise(data: &[u8]) {
    let (mut daemon, client) = UnixStream::pair().expect("a socket pair");
    daemon
        .set_nonblocking(true)
        .expect("the daemon's end not blocking");
    // What the socket takes of the input is what the client reads: the
    // same input always the same bytes.
    let mut said = data;
    while !said.is_empty() {
        match daemon.write(said) {
            Ok(written) => said = &said[written..],
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    daemon
        .shutdown(Shutdown::Write)
        .expect("the daemon's end closed for writing");
    daemon
        .set_nonblocking(false)
        .expect("the daemon's end blocking");
    // What the client sends, read until it hangs up: its writes never
    // wait for room, whatever the input makes it answer.
    let heard = std::thread::spawn(move || {
        let mut heard = [0_u8; 4096];
        while let Ok(1..) = daemon.read(&mut heard) {}
    });
    client
        .set_nonblocking(true)
        .expect("the client's end not blocking");
    if let Ok(mut connection) =
        Connection::greeted_on(OwnedFd::from(client), &Properties::new(), WITHIN)
    {
        // Each event takes a byte of the input at least: no more turns
        // than there are bytes.
        for _ in 0..=data.len() {
            match connection.receive(WITHIN) {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    }
    // The client's end is closed with the connection: the reader ends.
    heard.join().expect("the daemon's side read to its end");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
