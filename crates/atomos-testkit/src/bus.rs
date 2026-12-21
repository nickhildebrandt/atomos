// SPDX-License-Identifier: Apache-2.0

//! A D-Bus bus of the test's own, waited for: `dbus-daemon` says its
//! address only once it has bound its socket and listens
//! (`--print-address`), and [`address`] reads it within
//! [`Timeout::Start`], on a thread of its own, so that a daemon that hangs
//! before it says it fails the test in its time rather than holds it.
//!
//! The one way every crate's tests wait for their bus. Starting
//! `dbus-daemon` itself stays in each crate's `tests/common/`: a test may
//! run a program (§3), and the harness's sources run none but on the paths
//! the check of external commands lists.

use std::io::{BufRead as _, BufReader, Read};
use std::sync::mpsc;

use crate::timeout::Timeout;

/// The address `said` -- `dbus-daemon`'s standard output -- says on its
/// first line, within [`Timeout::Start`]: `unix:path=...,guid=...`. None
/// where it says nothing else in that time, or ends first.
#[must_use]
pub fn address(said: impl Read + Send + 'static) -> Option<String> {
    let (sender, received) = mpsc::channel();
    std::thread::spawn(move || {
        // Nothing read is no address.
        let mut line = String::new();
        BufReader::new(said).read_line(&mut line).ok();
        // The test may have given up already: nobody to tell.
        sender.send(line).ok();
    });
    let line = received
        .recv_timeout(Timeout::Start.duration())
        .unwrap_or_default();
    let address = line.trim();
    address
        .starts_with("unix:path=")
        .then(|| address.to_owned())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::address;

    #[test]
    fn the_address_is_the_first_line_dbus_daemon_says() {
        assert_eq!(
            address(Cursor::new(b"unix:path=/tmp/bus,guid=ab\n".to_vec())).as_deref(),
            Some("unix:path=/tmp/bus,guid=ab")
        );
    }

    #[test]
    fn a_daemon_that_ends_or_says_something_else_says_no_address() {
        assert_eq!(address(Cursor::new(Vec::new())), None);
        assert_eq!(address(Cursor::new(b"Failed to start\n".to_vec())), None);
    }
}
