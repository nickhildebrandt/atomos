// SPDX-License-Identifier: Apache-2.0

//! The reference broker: Debian's `dbus-daemon`, started on a socket in a
//! shallow directory of its own with a session bus's configuration that
//! reads nothing of the machine's -- no service directory but one of its
//! own a test fills ([`Reference::serving`]), `EXTERNAL`
//! authentication alone, and every connection allowed to own every name,
//! to send to every other and to receive from it -- which `dbus-daemon`
//! 1.16 denies where no rule allows it -- as atomos's own session bus
//! allows them; eavesdropping not, which atomos's broker refuses.
//! The oracle the broker is held to conversation for conversation
//! (`tests/differential.rs`); every other test of atomos meets atomos's own
//! broker.
//!
//! **Listening once it is started.** `dbus-daemon` says its address
//! (`--print-address`) only once it listens -- a client connecting between
//! its `bind(2)` and its `listen(2)` is refused -- so the bus is ready when
//! that line is read, within [`Timeout::Start`] (measurement 0170).
//!
//! **Debian's, pinned.** The daemon is Debian's, pinned and laid over the
//! machine's own in a namespace of its own (decision 0077), never the
//! machine's. It is a [`Kept`] program ([`Kept::pinned`]), under the
//! environment's `setpriv --pdeathsig KILL`: the kernel kills it when the
//! thread that started it ends, however the test ends.

use std::io::{BufRead as _, BufReader};
use std::sync::mpsc;

use atomos_testkit::run::Kept;
use atomos_testkit::timeout::Timeout;

/// The daemon.
const DAEMON: &str = "dbus-daemon";

/// Its configuration: the `<listen>` it needs to start is replaced by the
/// command line's address.
const CONFIGURATION: &str = r#"<busconfig>
  <type>session</type>
  <listen>unix:path=/nonexistent/the-test-names-its-own</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#;

/// The reference broker, listening.
pub(crate) struct Reference {
    /// The daemon, ended before its directory is removed: the fields are
    /// dropped in their order.
    _daemon: Kept,
    _directory: tempfile::TempDir,
    /// Where it is, as a connection is told.
    pub(crate) address: String,
}

impl Reference {
    /// The reference broker, listening once this returns.
    pub(crate) fn start() -> Self {
        Self::serving(&[])
    }

    /// The reference broker, listening once this returns, reading the
    /// service files `files` -- each its file's name and its text -- from a
    /// service directory of its own (`<servicedir>`) as it starts; with
    /// none, no service directory at all.
    pub(crate) fn serving(files: &[(&str, &str)]) -> Self {
        let directory =
            atomos_testkit::shallow::directory("bus-reference").expect("a directory of its own");
        let mut written = CONFIGURATION.to_owned();
        if !files.is_empty() {
            let services = directory.path().join("services");
            std::fs::create_dir(&services).expect("its service directory");
            for (name, text) in files {
                std::fs::write(services.join(name), text).expect("a service file, written");
            }
            written = written.replace(
                "</busconfig>",
                &format!(
                    "  <servicedir>{}</servicedir>\n</busconfig>",
                    services.display()
                ),
            );
        }
        let configuration = directory.path().join("bus.conf");
        std::fs::write(&configuration, written).expect("its configuration, written");
        let mut daemon = Kept::pinned(
            DAEMON,
            [
                format!("--config-file={}", configuration.display()),
                "--nofork".to_owned(),
                "--nopidfile".to_owned(),
                "--print-address=1".to_owned(),
                format!(
                    "--address=unix:path={}",
                    directory.path().join("bus").display()
                ),
            ],
        )
        .expect("unshare starts: util-linux is installed");
        // Read on a thread of its own, so that the wait is bounded.
        let said = daemon.said().expect("its output");
        let (sender, received) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(said).read_line(&mut line);
            let _ = sender.send(line);
        });
        let address = received
            .recv_timeout(Timeout::Start.duration())
            .unwrap_or_default()
            .trim()
            .to_owned();
        assert!(
            address.starts_with("unix:path="),
            "{DAEMON} did not say where it listens within {:?}: {address:?}",
            Timeout::Start.duration()
        );
        Self {
            _daemon: daemon,
            _directory: directory,
            address,
        }
    }
}
