// SPDX-License-Identifier: Apache-2.0

//! What the keyring's tests on a bus share: the bus.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use atomos_testkit::timeout::Timeout;
use dbus::blocking::LocalConnection;

/// How long the bus is waited for.
const PATIENCE: Duration = Timeout::Start.duration();

/// A bus of the test's own, gone when the test is.
pub(crate) struct Bus {
    daemon: Child,
    _directory: tempfile::TempDir,
    /// Where it is, as a connection is told.
    pub(crate) address: String,
}

impl Bus {
    /// A bus, on a socket in a directory named after the test.
    pub(crate) fn start(name: &str) -> Self {
        // Under the system's temporary directory, not CARGO_TARGET_TMPDIR:
        // dbus-daemon binds the socket by its path, which deep in a checkout
        // is longer than a socket's address holds (108 bytes), and another
        // process cannot be handed this one's /proc/self/fd.
        let directory = tempfile::Builder::new()
            .prefix(&format!("atomos-keyring-{name}-"))
            .tempdir()
            .expect("a directory of the test's own");
        let socket = directory.path().join("bus");
        let daemon = Command::new("dbus-daemon")
            .arg("--session")
            .arg("--nofork")
            .arg("--nopidfile")
            .arg(format!("--address=unix:path={}", socket.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("dbus-daemon: {}", atomos_journal::said(&error)));
        let started = Instant::now();
        while !socket.exists() {
            assert!(started.elapsed() < PATIENCE, "the bus did not come up");
            std::thread::sleep(Duration::from_millis(10));
        }
        Self {
            daemon,
            _directory: directory,
            address: format!("unix:path={}", socket.display()),
        }
    }
}

/// A connection to the bus at `address`: made on the thread that is to use
/// it, as a connection stays on its thread.
pub(crate) fn connected(address: &str) -> LocalConnection {
    LocalConnection::new_address(address)
        .unwrap_or_else(|error| panic!("a connection to the bus: {}", atomos_journal::said(&error)))
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}
