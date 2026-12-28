// SPDX-License-Identifier: Apache-2.0

//! The reference broker: Debian's `dbus-daemon`, started on a socket in the
//! kit's directory of its own, whose path is short wherever it lies, with a
//! session bus's configuration that reads nothing of the machine's -- no
//! service directory but one of its own a test fills
//! ([`Reference::serving`]), `EXTERNAL`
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
use std::path::Path;
use std::sync::mpsc;

use atomos_testkit::run::Kept;
use atomos_testkit::timeout::Timeout;

/// The daemon.
const DAEMON: &str = "dbus-daemon";

/// The daemon's path, as the environment and an image lay it.
const PROGRAM: &str = "/usr/bin/dbus-daemon";

/// Its configuration's head: the `<listen>` it needs to start is replaced
/// by the command line's address.
const HEAD: &str = r"<busconfig>
  <type>session</type>
  <listen>unix:path=/nonexistent/the-test-names-its-own</listen>
  <auth>EXTERNAL</auth>
";

/// The policy of a session bus as atomos's own: everything allowed but
/// eavesdropping.
const SESSION: &str = r#"  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
"#;

/// The policy of a system bus as atomos's own holds it before any file
/// (`atomos_bus_policy::Policy::of`): system.conf's default context, the
/// bus's own interfaces open, and the requested replies `dbus-daemon`
/// lets through by its rules and the broker by its own bookkeeping -- and
/// every user let connect, as system.conf lets them (`<allow user="*"/>`)
/// and as the broker lets whoever reaches its socket: `dbus-daemon` lets
/// none but its own user connect otherwise.
const SYSTEM: &str = r#"  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow send_destination="org.freedesktop.DBus"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
  </policy>
"#;

/// The reference broker, listening.
pub(crate) struct Reference {
    /// The daemon, ended before its directory is removed: the fields are
    /// dropped in their order.
    _daemon: Kept,
    _directory: atomos_testkit::shallow::Directory,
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
        Self::configured(&format!("{HEAD}{SESSION}</busconfig>\n"), files)
    }

    /// The reference broker of a system bus with `policies` -- `<policy>`
    /// elements, as a file of the system bus's writes them -- after its
    /// defaults, listening once this returns.
    pub(crate) fn system(policies: &str) -> Self {
        Self::configured(&format!("{HEAD}{SYSTEM}{policies}</busconfig>\n"), &[])
    }

    /// The reference broker of a system bus with `policies`, as
    /// [`Reference::system`], listening on the abstract socket `name`, and
    /// started in the test's own user namespace -- in a mount namespace of
    /// its own, the environment and then `accounts`, a directory holding an
    /// `etc` of the test's users and groups, laid over the machine's
    /// ([`atomos_testkit::oracle::laid_over_with`]) -- rather than in one
    /// beneath it that maps the test's user alone: the kernel tells it each
    /// connection's user and groups as the test's process sees them, and it
    /// finds them in `accounts`' files. For a test that runs as root of a
    /// user namespace of its own, whose parties connect as the users its
    /// subordinate ids map.
    pub(crate) fn system_of_principals(policies: &str, accounts: &Path, name: &str) -> Self {
        let directory =
            atomos_testkit::shallow::directory("bus-reference").expect("a directory of its own");
        let text = format!("{HEAD}{SYSTEM}{policies}</busconfig>\n");
        let configuration = directory.path().join("bus.conf");
        std::fs::write(&configuration, &text).expect("its configuration, written");
        // The environment's, never the machine's: refused where it holds none.
        let program = atomos_testkit::oracle::path(PROGRAM);
        assert!(program.is_file(), "{}", program.display());
        let script = format!(
            "{}; exec \"$@\"",
            atomos_testkit::oracle::laid_over_with(&[accounts])
        );
        let daemon = Kept::started(
            "unshare",
            [
                "--mount".to_owned(),
                "--".to_owned(),
                "sh".to_owned(),
                "-c".to_owned(),
                script,
                "sh".to_owned(),
                PROGRAM.to_owned(),
                format!("--config-file={}", configuration.display()),
                "--nofork".to_owned(),
                "--nopidfile".to_owned(),
                "--print-address=1".to_owned(),
                format!("--address=unix:abstract={name}"),
            ],
        )
        .expect("setpriv starts: util-linux is installed");
        Self::listening(daemon, directory, &text)
    }

    /// The reference broker of `configuration`, listening once this
    /// returns, with the service files `files` in a service directory of
    /// its own ([`Reference::serving`]).
    fn configured(text: &str, files: &[(&str, &str)]) -> Self {
        let directory =
            atomos_testkit::shallow::directory("bus-reference").expect("a directory of its own");
        let mut written = text.to_owned();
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
        std::fs::write(&configuration, &written).expect("its configuration, written");
        let daemon = Kept::pinned(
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
        Self::listening(daemon, directory, &written)
    }

    /// `daemon`, started with its configuration `text` in `directory`,
    /// once it says where it listens.
    fn listening(
        mut daemon: Kept,
        directory: atomos_testkit::shallow::Directory,
        text: &str,
    ) -> Self {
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
            address.starts_with("unix:"),
            "{DAEMON} did not say where it listens within {:?}: {address:?}; its \
             configuration:\n{text}",
            Timeout::Start.duration()
        );
        Self {
            _daemon: daemon,
            _directory: directory,
            address,
        }
    }
}
