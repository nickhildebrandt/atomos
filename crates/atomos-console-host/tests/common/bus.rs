// SPDX-License-Identifier: GPL-3.0-or-later

//! A bus of the test's own: Debian's `dbus-daemon`, started on a socket in
//! a directory of its own, with a configuration written there that reads
//! nothing of the machine's -- no service directory, so that it activates
//! nothing, `EXTERNAL` authentication alone, and every connection allowed
//! to own every name and to send to every other, as a session bus lets
//! one.
//!
//! The bus is listening once [`Bus::start`] returns: `dbus-daemon` says its
//! address only after it bound its socket (`--print-address`). It is
//! stopped, and its directory removed, when the [`Bus`] is dropped.

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;

use atomos_testkit::timeout::Timeout;

/// The bus's configuration. dbus-daemon needs a `<listen>` to start; the
/// command line puts the address of the test's own in its place.
const CONFIGURATION: &str = r#"<busconfig>
  <type>session</type>
  <listen>unix:path=/nonexistent/the-test-names-its-own</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#;

/// A bus of the test's own.
#[derive(Debug)]
pub(crate) struct Bus {
    daemon: Child,
    /// The directory its socket and configuration are in, removed with it.
    _directory: tempfile::TempDir,
    /// Where it is, as a connection is told.
    address: String,
}

impl Bus {
    /// Where it is, as a connection is told.
    #[must_use]
    pub(crate) fn address(&self) -> &str {
        &self.address
    }

    /// A bus, listening, in a directory whose name starts with `name`.
    ///
    /// # Panics
    ///
    /// Where `dbus-daemon` cannot be started or does not say its address
    /// within [`Timeout::Start`]: a test without its bus cannot run.
    #[must_use]
    pub(crate) fn start(name: &str) -> Self {
        // Under the system's temporary directory, not CARGO_TARGET_TMPDIR:
        // dbus-daemon binds the socket by its path, which deep in a checkout
        // is longer than a socket's address holds (108 bytes).
        let directory = tempfile::Builder::new()
            .prefix(&format!("atomos-bus-{name}-"))
            .tempdir()
            .unwrap_or_else(|error| {
                panic!(
                    "a directory of the test's own: {}",
                    atomos_journal::said(&error)
                )
            });
        let configuration = directory.path().join("bus.conf");
        std::fs::write(&configuration, CONFIGURATION).unwrap_or_else(|error| {
            panic!("the bus's configuration: {}", atomos_journal::said(&error))
        });
        let mut daemon = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", configuration.display()))
            .arg("--nofork")
            .arg("--nopidfile")
            .arg("--print-address=1")
            .arg(format!(
                "--address=unix:path={}",
                directory.path().join("bus").display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("dbus-daemon: {}", atomos_journal::said(&error)));
        let said = daemon.stdout.take();
        let (sender, received) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            if let Some(said) = said {
                let _ = BufReader::new(said).read_line(&mut line);
            }
            let _ = sender.send(line);
        });
        let address = received
            .recv_timeout(Timeout::Start.duration())
            .unwrap_or_default()
            .trim()
            .to_owned();
        assert!(
            address.starts_with("unix:path="),
            "dbus-daemon did not say where it listens: {address:?}"
        );
        Self {
            daemon,
            _directory: directory,
            address,
        }
    }

    /// Stops the bus: its connections see their socket closed.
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
