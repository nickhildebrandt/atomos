// SPDX-License-Identifier: Apache-2.0

//! Debian's `dbus-daemon`, a bus of a test's own: the reader a bus policy
//! file an image ships is held on while the images run it (roadmap M22.39;
//! `atomos-bus` reads no policy file before M22.37, and generated
//! configuration is checked by the program that reads it, CONTRIBUTING
//! §7). Every other test that speaks D-Bus meets atomos's own broker
//! ([`atomos_testkit_bus::bus`]).
//!
//! **What it is configured as.** [`DbusDaemon::system`] refuses as an
//! image's system bus does -- Debian's `system.conf` of dbus 1.16, its
//! default context whole: every method call refused but to the bus
//! itself, no name owned, every connection let in -- and reads the policy
//! a test hands it as the one file of its `system.d`, last. A policy's
//! `user=` names an account by name or number; one the machine does not
//! have is a policy `dbus-daemon` leaves out whole, so a test names its own
//! account or one every machine has ([`NOBODY`]). [`DbusDaemon::session`]
//! lets every connection own every name, send to every other and watch
//! them, for a service a test drives over a bus that refuses nothing. It
//! reads nothing of the machine's: no service directory, so that it
//! activates nothing.
//!
//! **Listening once it is started.** `dbus-daemon` says its address
//! (`--print-address`) only once it listens, and says nothing where it
//! ended before; the address is read within [`Timeout::Start`]. It is a
//! [`Kept`] program, under `setpriv --pdeathsig KILL`, ended with its test
//! however the test ends, and stopped, its directory removed, when the
//! [`DbusDaemon`] is dropped.

use std::io::{BufRead as _, BufReader};
use std::sync::mpsc;

use atomos_dbus::connection::Connection;
use atomos_testkit::run::Kept;
use atomos_testkit::timeout::Timeout;

/// Debian's `nobody`, an account every machine has: an account outside a
/// policy that names another.
pub const NOBODY: u32 = 65_534;

/// Debian's `system.conf` (dbus 1.16), its default context whole, with
/// `policy.conf` beside it read last, as the system bus reads `system.d`.
/// The `<listen>` `dbus-daemon` needs to start is replaced by the command
/// line's address.
const SYSTEM: &str = r#"<busconfig>
  <type>system</type>
  <listen>unix:path=/nonexistent/the-test-names-its-own</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Introspectable"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Properties"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Containers1"/>
    <deny send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus" send_member="UpdateActivationEnvironment"/>
    <deny send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Debug.Stats"/>
    <deny send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.systemd1.Activator"/>
  </policy>
  <include ignore_missing="yes">policy.conf</include>
</busconfig>
"#;

/// A bus that refuses nothing: every name anyone's, every message anyone's
/// to send and to watch.
const SESSION: &str = r#"<busconfig>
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

/// The bus, listening.
#[derive(Debug)]
pub struct DbusDaemon {
    /// The daemon, ended before its directory is removed: the fields are
    /// dropped in their order.
    daemon: Kept,
    _directory: tempfile::TempDir,
    address: String,
}

impl DbusDaemon {
    /// A bus refusing as an image's system bus does, reading `policy` as
    /// the one file of its `system.d`, where there is one; its directory
    /// named after `topic`.
    ///
    /// # Panics
    ///
    /// Where `dbus-daemon` cannot be started or does not say its address
    /// within [`Timeout::Start`]: a test without its bus cannot run.
    #[must_use]
    pub fn system(topic: &str, policy: Option<&str>) -> Self {
        Self::configured(topic, SYSTEM, policy)
    }

    /// A bus that refuses nothing, its directory named after `topic`.
    ///
    /// # Panics
    ///
    /// As [`DbusDaemon::system`].
    #[must_use]
    pub fn session(topic: &str) -> Self {
        Self::configured(topic, SESSION, None)
    }

    /// A bus of `configuration`, `policy` the file it includes.
    fn configured(topic: &str, configuration: &str, policy: Option<&str>) -> Self {
        // Shallow (§5d rule 31): dbus-daemon binds the socket by its path,
        // which deep in a checkout is longer than an address holds.
        let directory =
            atomos_testkit::shallow::directory(topic).expect("a directory of the test's own");
        if let Some(policy) = policy {
            std::fs::write(directory.path().join("policy.conf"), policy).expect("the policy");
        }
        let written = directory.path().join("bus.conf");
        std::fs::write(&written, configuration).expect("the bus's configuration");
        let mut daemon = Kept::started(
            "dbus-daemon",
            [
                format!("--config-file={}", written.display()),
                "--nofork".to_owned(),
                "--nopidfile".to_owned(),
                "--print-address=1".to_owned(),
                format!(
                    "--address=unix:path={}",
                    directory.path().join("bus").display()
                ),
            ],
        )
        .expect("setpriv starts: util-linux is installed");
        let said = daemon.said().expect("its standard output");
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
        assert!(
            address.starts_with("unix:"),
            "dbus-daemon ended before it listened: {address:?}"
        );
        Self {
            daemon,
            _directory: directory,
            address,
        }
    }

    /// Where it is, as a connection is told.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// A connection to it.
    ///
    /// # Panics
    ///
    /// Where it cannot be connected to within [`Timeout::Answer`].
    #[must_use]
    pub fn connect(&self) -> Connection {
        Connection::open(&self.address, Timeout::Answer.duration()).expect("connected")
    }

    /// Stops the bus: its connections see their socket closed.
    pub fn stop(&mut self) {
        self.daemon.stop();
    }
}
