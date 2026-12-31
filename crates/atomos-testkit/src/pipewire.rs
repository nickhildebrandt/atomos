// SPDX-License-Identifier: Apache-2.0

//! PipeWire's own daemon, the one the image ships (Debian's `pipewire`,
//! which `ci/host-setup.sh` installs), on a runtime directory of a test's
//! own, with no session manager and no session daemon behind it (the gate
//! machines mask the user's `pipewire.socket`; a test never leans on one):
//! the one daemon atomos-pipewire's tests and the session policy's start.
//! The testkit knows no client of PipeWire's: a test makes its own
//! connection, by [`Daemon::directory`] and a socket's name.
//!
//! **Its sockets.** It listens on two, as the image's daemon does: the
//! programs' [`CLIENTS`], whose clients `libpipewire-module-access` leaves
//! without permissions until a manager grants them, and the manager's
//! [`MANAGER`], whose clients it leaves unrestricted.
//!
//! **Handed over, never waited for.** The kernel says nothing when a
//! socket starts to listen, so a test that let the daemon bind its own
//! sockets could only ask again and again whether they accept yet -- a
//! poll, and a client that came first was refused. Instead the test binds
//! both and listens on them before the daemon runs, and hands them to it as
//! systemd hands a service its sockets (`sd_listen_fds(3)`: `LISTEN_FDS`,
//! `LISTEN_FDNAMES`, the descriptors from 3 on, and `LISTEN_PID`, the
//! daemon's own ID, which a shell that becomes the daemon sets to its own,
//! `$$`). A client connects the moment [`Daemon::started`] returns: the
//! kernel queues the connection on the listening socket until the daemon,
//! its configuration read, accepts it -- an event, no pause and no race
//! (CONTRIBUTING §5d rule 44). PipeWire 1.4.2's native protocol module
//! takes a handed socket by its path: for each socket of its configuration
//! it looks through the descriptors handed for a listening one bound to
//! `<runtime directory>/<name>`, names unread, and says `Found socket
//! activation socket for '<path>'` where it takes it (seen on a build VM,
//! 2026-12-29, names given in the wrong order and none: taken all the
//! same). A daemon that ends closes the last descriptor of each, so a
//! client queued there is refused rather than left waiting.
//!
//! **Its configuration.** [`configuration`]: the modules every test of a
//! client and of a session policy reaches -- the native protocol on both
//! sockets, the access module judging by socket, and the factories a
//! policy makes its objects through (`spa-node-factory`,
//! `spa-device-factory`, `client-node`, `client-device`, `adapter`,
//! `link-factory`, `metadata`) with the plugins they load -- the driver
//! that clocks the graph, the `default` metadata, and a test's own objects
//! besides. [`Daemon::started_with`] takes a configuration whole, for a
//! test of another, such as the access module in another mode.
//!
//! **Its directory** is a shallow one ([`crate::shallow`]), never under
//! `CARGO_TARGET_TMPDIR`: the sockets are bound by their paths, which at
//! the coverage stage's depth are longer than an address holds. It holds
//! the configuration and the daemon's log too, and is removed once the
//! daemon, ended with its [`Daemon`] or with the thread that started it
//! ([`crate::run::orphanless`]), is gone.

use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Child;

/// The programs' socket, whose clients wait for a manager's grant.
pub const CLIENTS: &str = "pipewire-0";

/// The manager's socket, whose clients are unrestricted.
pub const MANAGER: &str = "pipewire-0-manager";

/// The daemon, found on the `PATH` as Debian installs it.
const PROGRAM: &str = "pipewire";

/// The shell that becomes the daemon: its own ID in `LISTEN_PID`, which
/// only the process itself knows before it runs the program, and the two
/// sockets, handed to it as its standard input and output, moved to the
/// descriptors 3 and 4 the protocol hands them at -- in the order
/// `LISTEN_FDNAMES` names them -- its standard output then the log. `$0`
/// is the daemon, `$1` its configuration.
const HANDED: &str =
    r#"LISTEN_PID=$$; export LISTEN_PID; exec "$0" -c "$1" 3<&0 4<&1 0</dev/null 1>&2"#;

/// The name of the daemon's log in its directory.
const LOG: &str = "daemon.log";

/// The daemon's properties, plugins and modules.
const MODULES: &str = r#"context.properties = { core.daemon = true core.name = pipewire-0 }
context.spa-libs = {
    audio.convert.* = audioconvert/libspa-audioconvert
    audio.adapt = audioconvert/libspa-audioconvert
    support.* = support/libspa-support
    api.alsa.* = alsa/libspa-alsa
}
context.modules = [
    { name = libpipewire-module-protocol-native
        args = { sockets = [ { name = "pipewire-0" } { name = "pipewire-0-manager" } ] } }
    { name = libpipewire-module-spa-node-factory }
    { name = libpipewire-module-spa-device-factory }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-client-device }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-link-factory }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-access
        args = { access.socket = { pipewire-0 = "default" pipewire-0-manager = "unrestricted" } } }
]
"#;

/// The objects of every configuration: the driver that clocks the graph,
/// and the `default` metadata, which the daemon holds itself.
const OBJECTS: &str = r"    { factory = spa-node-factory
        args = { factory.name = support.node.driver node.name = Dummy-Driver priority.driver = 200000 } }
    { factory = metadata args = { metadata.name = default } }
";

/// The daemon's configuration (the module's words), `objects` -- items of
/// `context.objects`, as PipeWire's configuration writes them, or nothing
/// -- made after the driver and the metadata.
#[must_use]
pub fn configuration(objects: &str) -> String {
    format!("{MODULES}context.objects = [\n{OBJECTS}{objects}]\n")
}

/// The daemon, both its sockets listening; it ends with this.
#[derive(Debug)]
pub struct Daemon {
    /// The daemon.
    child: Child,
    /// The directory, held open, which its sockets are reached through.
    opened: File,
    /// Its runtime directory: its sockets, its configuration, its log;
    /// removed after the daemon ended.
    directory: crate::shallow::Directory,
}

impl Daemon {
    /// A daemon of [`configuration`] with no objects of a test's own.
    ///
    /// # Panics
    ///
    /// As [`Daemon::started_with`].
    #[must_use]
    pub fn started() -> Self {
        Self::started_with(&configuration(""))
    }

    /// A daemon of `configuration` -- a whole configuration's text --
    /// started on a runtime directory of its own, its two sockets bound,
    /// listening and handed to it: a client may connect at once.
    ///
    /// # Panics
    ///
    /// Where its directory, its configuration, its log or its sockets
    /// cannot be made, or the shell that becomes it cannot be started: a
    /// test without its daemon cannot run. A daemon that cannot start --
    /// not installed, refusing its configuration -- is no panic here: it
    /// ends, and a client finds its socket closed, the daemon's [`log`]
    /// saying why.
    ///
    /// [`log`]: Daemon::log
    #[must_use]
    pub fn started_with(configuration: &str) -> Self {
        let directory =
            crate::shallow::directory("pipewire").expect("a directory of the test's own");
        let written = directory.path().join("pipewire.conf");
        std::fs::write(&written, configuration).expect("the daemon's configuration");
        let log = File::create(directory.path().join(LOG)).expect("the daemon's log");
        let clients =
            UnixListener::bind(directory.path().join(CLIENTS)).expect("its clients' socket");
        let manager =
            UnixListener::bind(directory.path().join(MANAGER)).expect("its manager's socket");
        // The test's own ends of the sockets go with the command, at the
        // end of this statement: the daemon's are then the only ones.
        let child = crate::run::orphanless("/bin/sh")
            .args([
                OsStr::new("-c"),
                OsStr::new(HANDED),
                OsStr::new(PROGRAM),
                written.as_os_str(),
            ])
            .env("LISTEN_FDS", "2")
            .env("LISTEN_FDNAMES", format!("{CLIENTS}:{MANAGER}"))
            .env("XDG_RUNTIME_DIR", directory.path())
            .env("PIPEWIRE_RUNTIME_DIR", directory.path())
            .env("PIPEWIRE_DEBUG", "3")
            .env_remove("PIPEWIRE_REMOTE")
            .stdin(OwnedFd::from(clients))
            .stdout(OwnedFd::from(manager))
            .stderr(log)
            .spawn()
            .expect("setpriv and the shell start: util-linux and dash are installed");
        let opened = File::open(directory.path()).expect("the runtime directory, open");
        Self {
            child,
            opened,
            directory,
        }
    }

    /// The path of the socket `name`, for a program a test runs.
    #[must_use]
    pub fn socket(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    /// Its runtime directory, for a program a test runs.
    #[must_use]
    pub fn runtime(&self) -> &Path {
        self.directory.path()
    }

    /// Its runtime directory, held open: a client reaches a socket through
    /// it by the socket's name, however deep the directory lies.
    #[must_use]
    pub fn directory(&self) -> BorrowedFd<'_> {
        self.opened.as_fd()
    }

    /// What the daemon wrote so far, at `PIPEWIRE_DEBUG=3`: nothing where
    /// its log cannot be read.
    #[must_use]
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.directory.path().join(LOG)).unwrap_or_default()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;

    use super::Daemon;
    use crate::peers::readable;
    use crate::timeout::Timeout;

    /// Connects to `daemon`'s socket `name` once, at once and never again,
    /// hangs up, and returns once the daemon hung up too: the daemon
    /// accepted the connection the kernel queued, on the very socket the
    /// test bound, and dropped the client that said nothing.
    fn served(daemon: &Daemon, name: &str) {
        let connected = UnixStream::connect(daemon.socket(name));
        let mut connection = connected.unwrap_or_else(|error| {
            panic!(
                "{name} refused a client at once: {}; the daemon said: {}",
                atomos_error::said(&error),
                daemon.log()
            )
        });
        connection
            .shutdown(std::net::Shutdown::Write)
            .expect("hung up");
        assert!(
            readable(&connection, Timeout::Answer),
            "{name}: the daemon never hung up; it said: {}",
            daemon.log()
        );
        let mut rest = Vec::new();
        let read = connection.read_to_end(&mut rest);
        assert!(
            read.is_ok(),
            "{name}: {read:?}; the daemon said: {}",
            daemon.log()
        );
    }

    /// Whether `daemon`'s log says it took the handed socket `name`.
    fn taken(daemon: &Daemon, name: &str) -> bool {
        daemon.log().contains(&format!(
            "Found socket activation socket for '{}'",
            daemon.socket(name).display()
        ))
    }

    mod handed {
        use std::os::unix::fs::MetadataExt as _;

        use super::super::{CLIENTS, Daemon, MANAGER};
        use super::{served, taken};

        /// Verifies: STD-TEST-12. Technique: scenario, a client the moment
        /// the daemon is started, on each socket, with no retry. Oracle:
        /// `sd_listen_fds(3)` -- the connection is accepted on the socket
        /// the test bound -- and the daemon's own word that it took each.
        #[test]
        fn a_client_connects_the_moment_the_daemon_is_started_and_is_served_there() {
            let daemon = Daemon::started();
            for name in [CLIENTS, MANAGER] {
                served(&daemon, name);
            }
            // Accepting, it read its configuration, and said what it took.
            for name in [CLIENTS, MANAGER] {
                assert!(taken(&daemon, name), "{name}: {}", daemon.log());
            }
            let opened = std::fs::File::from(
                daemon
                    .directory()
                    .try_clone_to_owned()
                    .expect("the directory"),
            );
            let opened = opened.metadata().expect("its status");
            let runtime = std::fs::metadata(daemon.runtime()).expect("its status");
            assert_eq!((opened.dev(), opened.ino()), (runtime.dev(), runtime.ino()));
            assert_eq!(daemon.socket(CLIENTS), daemon.runtime().join("pipewire-0"));
        }
    }

    mod configured {
        use super::super::{Daemon, MANAGER, configuration};
        use super::served;

        /// A node of the test's own, named as no other is.
        const OWN: &str = r"    { factory = spa-node-factory
        args = { factory.name = support.node.driver node.name = atomos-testkit-own } }
";

        /// Verifies: STD-TEST-12. Technique: partition, the configuration
        /// with no objects of the test's own and with one. Oracle: the
        /// daemon's own word of each node it made, once it accepts.
        #[test]
        fn the_daemon_reads_the_configuration_it_is_started_with() {
            let plain = Daemon::started();
            let own = Daemon::started_with(&configuration(OWN));
            for daemon in [&plain, &own] {
                served(daemon, MANAGER);
                assert!(daemon.log().contains("(Dummy-Driver-"), "{}", daemon.log());
            }
            assert!(
                !plain.log().contains("(atomos-testkit-own-"),
                "{}",
                plain.log()
            );
            assert!(own.log().contains("(atomos-testkit-own-"), "{}", own.log());
        }
    }

    mod ended {
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;

        use super::super::{CLIENTS, Daemon};
        use crate::peers::readable;
        use crate::timeout::Timeout;

        /// Verifies: STD-TEST-12. Technique: state transition, a daemon
        /// serving a client, then dropped. Oracle: unix(7) -- a connection
        /// reads its end once the last descriptor of the other end is
        /// closed -- and the directory gone.
        #[test]
        fn a_dropped_daemon_ends_its_clients_connections_and_its_directory_goes() {
            let daemon = Daemon::started();
            let mut client = UnixStream::connect(daemon.socket(CLIENTS)).expect("connected");
            let runtime = daemon.runtime().to_owned();
            drop(daemon);
            assert!(readable(&client, Timeout::Answer), "the connection ended");
            let mut rest = Vec::new();
            let read = client.read_to_end(&mut rest);
            assert!(
                read.is_ok()
                    || read
                        .as_ref()
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset),
                "{read:?}"
            );
            assert!(!runtime.exists(), "{}", runtime.display());
        }
    }
}
