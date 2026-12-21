// SPDX-License-Identifier: Apache-2.0

//! A bus of the test's own: Debian's `dbus-daemon`, started on a socket in
//! a directory of its own with the configuration under
//! `tests/fixtures/bus/`, and nothing of the machine's read.

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_testkit::timeout::Timeout;

/// How long a bus is waited for, and every answer on it.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// A bus of the test's own, gone when the test is.
pub(crate) struct Bus {
    daemon: Child,
    _directory: tempfile::TempDir,
    /// Where it is, as a connection is told.
    pub(crate) address: String,
}

impl Bus {
    /// A bus, listening once this returns: `dbus-daemon` says its address
    /// only after it bound its socket (`--print-address`).
    pub(crate) fn start() -> Self {
        // Under the system's temporary directory, not CARGO_TARGET_TMPDIR:
        // dbus-daemon binds the socket by its path, which deep in a checkout
        // is longer than a socket's address holds (108 bytes).
        let directory = tempfile::Builder::new()
            .prefix("atomos-portal-")
            .tempdir()
            .expect("a directory of the test's own");
        let configuration = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/bus/bus.conf");
        let mut daemon = Command::new("dbus-daemon")
            .arg(format!("--config-file={configuration}"))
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
            .unwrap_or_else(|error| panic!("dbus-daemon: {}", atomos_journal::said(&error)));
        let said = daemon.stdout.take().expect("its standard output");
        let (sender, received) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(said).read_line(&mut line);
            let _ = sender.send(line);
        });
        let address = received
            .recv_timeout(Timeout::Start.duration())
            .expect("dbus-daemon says its address once it listens")
            .trim()
            .to_owned();
        assert!(address.starts_with("unix:path="), "{address}");
        Self {
            daemon,
            _directory: directory,
            address,
        }
    }

    /// A connection to it.
    pub(crate) fn connect(&self) -> Connection {
        Connection::open(&self.address, PATIENCE)
            .unwrap_or_else(|error| panic!("a connection: {}", atomos_journal::said(&error)))
    }

    /// Stops it: its connections see their socket closed.
    pub(crate) fn stop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        self.stop();
    }
}
