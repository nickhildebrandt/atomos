// SPDX-License-Identifier: Apache-2.0

//! What the keyring's tests on a bus share: the bus.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use dbus::blocking::LocalConnection;

/// How long the bus is waited for.
const PATIENCE: Duration = Duration::from_secs(10);

/// A bus of the test's own, gone when the test is.
pub(crate) struct Bus {
    daemon: Child,
    directory: PathBuf,
    /// Where it is, as a connection is told.
    pub(crate) address: String,
}

impl Bus {
    /// A bus, on a socket in a directory named after the test.
    pub(crate) fn start(name: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("atomos-keyring-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("a directory for the bus");
        let socket = directory.join("bus");
        let daemon = Command::new("dbus-daemon")
            .arg("--session")
            .arg("--nofork")
            .arg("--nopidfile")
            .arg(format!("--address=unix:path={}", socket.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("dbus-daemon: {error}"));
        let started = Instant::now();
        while !socket.exists() {
            assert!(started.elapsed() < PATIENCE, "the bus did not come up");
            std::thread::sleep(Duration::from_millis(10));
        }
        Self {
            daemon,
            directory,
            address: format!("unix:path={}", socket.display()),
        }
    }
}

/// A connection to the bus at `address`: made on the thread that is to use
/// it, as a connection stays on its thread.
pub(crate) fn connected(address: &str) -> LocalConnection {
    LocalConnection::new_address(address)
        .unwrap_or_else(|error| panic!("a connection to the bus: {error}"))
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
