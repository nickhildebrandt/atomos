// SPDX-License-Identifier: Apache-2.0

//! A bus of the test's own: Debian's `dbus-daemon` under its session
//! configuration, on a socket in a directory of its own, nothing of the
//! machine's read, and waited for until it listens by atomos-testkit's one
//! wait.

use std::process::{Child, Command, Stdio};

use atomos_dbus::connection::Connection;
use atomos_testkit::timeout::Timeout;

/// A bus of the test's own, gone when the test is.
pub(crate) struct Bus {
    daemon: Child,
    _directory: tempfile::TempDir,
    /// Where it is, as a connection is told.
    pub(crate) address: String,
}

impl Bus {
    /// A bus, listening once this returns.
    pub(crate) fn start() -> Self {
        // Under the system's temporary directory, not CARGO_TARGET_TMPDIR:
        // dbus-daemon binds the socket by its path, which deep in a checkout
        // is longer than a socket's address holds (108 bytes).
        let directory = tempfile::Builder::new()
            .prefix("atomos-bluetooth-")
            .tempdir()
            .expect("a directory of the test's own");
        let mut daemon = Command::new("dbus-daemon")
            .arg("--session")
            .arg("--nofork")
            .arg("--nopidfile")
            .arg("--print-address=1")
            .arg(format!(
                "--address=unix:path={}",
                directory.path().join("bus").display()
            ))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon runs; the effect stage checks that it is installed");
        let said = daemon.stdout.take().expect("its standard output");
        let Some(address) = atomos_testkit::bus::address(said) else {
            daemon.kill().ok();
            daemon.wait().ok();
            panic!("dbus-daemon did not say its address");
        };
        Self {
            daemon,
            _directory: directory,
            address,
        }
    }

    /// A connection to it.
    pub(crate) fn connect(&self) -> Connection {
        Connection::open(&self.address, Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("a connection: {}", atomos_journal::said(&error)))
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        self.daemon.kill().ok();
        self.daemon.wait().ok();
    }
}
