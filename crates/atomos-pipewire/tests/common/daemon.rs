// SPDX-License-Identifier: Apache-2.0

//! PipeWire's own daemon, the one the image ships (Debian's `pipewire`,
//! which `ci/host-setup.sh` installs), on a runtime directory of the
//! test's own, with no session manager and no session daemon behind it
//! (the gate machines mask the user's `pipewire.socket`; a test never
//! leans on one).
//!
//! It listens on two sockets, as the access agent's daemon will: its
//! clients' `pipewire-0`, whose clients `libpipewire-module-access` leaves
//! without permissions -- suspended, their messages unread -- until a
//! manager grants them, and `pipewire-0-manager`, whose clients it leaves
//! unrestricted. Its graph holds two nodes: the driver that clocks it, and
//! a second driver standing in for a camera (`Video/Source`), so that
//! there is a node to grant and to take back.
//!
//! The runtime directory is a shallow one ([`atomos_testkit::shallow`]),
//! never under `CARGO_TARGET_TMPDIR`: the daemon binds its sockets by their
//! paths, which at the coverage stage's depth are longer than an address
//! holds. The client reaches them through the directory's descriptor.

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use atomos_pipewire::connection::Connection;
use atomos_pipewire::pod::Text;
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::Interface;
use atomos_pipewire::registry::Global;
use atomos_testkit::timeout::Timeout;

/// The socket whose clients wait for a manager's grant.
pub(crate) const RESTRICTED: &str = "pipewire-0";

/// The socket whose clients are unrestricted: the manager's.
pub(crate) const MANAGER: &str = "pipewire-0-manager";

/// The name of the node that stands in for a camera.
pub(crate) const CAMERA: &str = "atomos-test-camera";

/// The daemon's configuration: the native protocol on both sockets, the
/// access module judging by socket, and the two driver nodes.
const CONFIGURATION: &str = r#"context.properties = { core.daemon = true core.name = pipewire-0 }
context.spa-libs = { support.* = support/libspa-support }
context.modules = [
    { name = libpipewire-module-protocol-native
        args = { sockets = [ { name = "pipewire-0" } { name = "pipewire-0-manager" } ] } }
    { name = libpipewire-module-spa-node-factory }
    { name = libpipewire-module-access
        args = { access.socket = { pipewire-0 = "default" pipewire-0-manager = "unrestricted" } } }
]
context.objects = [
    { factory = spa-node-factory
        args = { factory.name = support.node.driver node.name = Dummy-Driver priority.driver = 200000 } }
    { factory = spa-node-factory
        args = { factory.name = support.node.driver node.name = atomos-test-camera media.class = Video/Source } }
]
"#;

/// The daemon's configuration for a session policy's tests: the native
/// protocol on both sockets, and the factories a policy makes its objects
/// through -- `spa-device-factory` hosting a device plugin in the daemon,
/// `adapter` wrapping a node in SPA's audio converter, `link-factory` and
/// `metadata` -- with the plugins they load, the driver that clocks the
/// graph, and the `default` metadata, which the daemon holds itself.
pub(crate) const POLICY: &str = r#"context.properties = { core.daemon = true core.name = pipewire-0 }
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
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-link-factory }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-access
        args = { access.socket = { pipewire-0 = "default" pipewire-0-manager = "unrestricted" } } }
]
context.objects = [
    { factory = spa-node-factory
        args = { factory.name = support.node.driver node.name = Dummy-Driver priority.driver = 200000 } }
    { factory = metadata args = { metadata.name = default } }
]
"#;

/// The daemon; it ends with this.
pub(crate) struct Daemon {
    /// Its runtime directory: its sockets, its configuration, its log.
    directory: atomos_testkit::shallow::Directory,
    /// The directory, held open, which its sockets are reached through.
    opened: File,
    /// The daemon.
    child: Child,
}

impl Daemon {
    /// A daemon started on a runtime directory of its own, both its
    /// sockets accepting.
    pub(crate) fn started() -> Self {
        Self::started_with(CONFIGURATION)
    }

    /// [`Daemon::started`], of `configuration`.
    pub(crate) fn started_with(configuration_text: &str) -> Self {
        // A shallow directory (CONTRIBUTING.md §5d rule 31): the daemon
        // binds its sockets by their paths.
        let directory = atomos_testkit::shallow::directory("pipewire-daemon")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let configuration = directory.path().join("pipewire.conf");
        std::fs::write(&configuration, configuration_text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let log = File::create(directory.path().join("daemon.log"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let errors = log
            .try_clone()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let child = atomos_testkit::run::orphanless("pipewire")
            .arg("-c")
            .arg(&configuration)
            .env("XDG_RUNTIME_DIR", directory.path())
            .env("PIPEWIRE_RUNTIME_DIR", directory.path())
            .env("PIPEWIRE_DEBUG", "3")
            .env_remove("PIPEWIRE_REMOTE")
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(errors)
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "pipewire, which ci/host-setup.sh installs: {}",
                    atomos_error::said(&error)
                )
            });
        let opened = File::open(directory.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let daemon = Self {
            directory,
            opened,
            child,
        };
        daemon.listening();
        daemon
    }

    /// The path of the socket `name`, for a program a test runs.
    pub(crate) fn socket(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    /// Its runtime directory, for a program a test runs.
    pub(crate) fn runtime(&self) -> &std::path::Path {
        self.directory.path()
    }

    /// Its runtime directory, held open.
    pub(crate) fn directory(&self) -> BorrowedFd<'_> {
        self.opened.as_fd()
    }

    /// A client connected to the socket `name`, its application named
    /// `application`.
    pub(crate) fn client(&self, name: &str, application: &str) -> Connection {
        Connection::open(
            self.directory(),
            name,
            &named(application),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| {
            panic!(
                "{}; the daemon said: {}",
                atomos_error::said(&error),
                self.log()
            )
        })
    }

    /// Waits until both of the daemon's sockets accept, an answer's
    /// timeout at most, saying the daemon's log where they do not: the
    /// kernel says nothing when a socket starts to listen
    /// (`atomos_testkit::accepting`), so whether it accepts is asked again.
    fn listening(&self) {
        let deadline = Instant::now() + Timeout::Answer.duration();
        while !(atomos_testkit::accepting::accepts(&self.socket(RESTRICTED))
            && atomos_testkit::accepting::accepts(&self.socket(MANAGER)))
        {
            assert!(
                Instant::now() < deadline,
                "the daemon's sockets did not accept in time; the daemon said: {}",
                self.log()
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the kernel says nothing when a socket starts to listen, so whether the daemon's sockets accept is asked again"
            )]
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// What the daemon wrote.
    pub(crate) fn log(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("daemon.log")).unwrap_or_default()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A daemon a test reaches: what it said, for a failed step's message.
pub(crate) trait Logged {
    /// What the daemon said, as far as the test can read it.
    fn said(&self) -> String;
}

impl Logged for Daemon {
    fn said(&self) -> String {
        self.log()
    }
}

/// The person's own daemon of the session the test runs in -- a QEMU test
/// hands the policy tests to a machine and runs one there --, reached at
/// the socket `pipewire-0` of `$XDG_RUNTIME_DIR`.
pub(crate) struct Session {
    /// The runtime directory, held open.
    opened: File,
}

impl Session {
    /// The session's daemon, its runtime directory opened.
    pub(crate) fn reached() -> Self {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").expect("a session's runtime directory");
        Self {
            opened: File::open(&runtime).expect("the runtime directory, open"),
        }
    }

    /// A client of the session's daemon, its application named
    /// `application`.
    pub(crate) fn client(&self, application: &str) -> Connection {
        Connection::open(
            self.opened.as_fd(),
            RESTRICTED,
            &named(application),
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }
}

impl Logged for Session {
    fn said(&self) -> String {
        "the session's daemon logs to the journal: journalctl --user -u pipewire".to_owned()
    }
}

/// A client's properties naming its application `application`.
pub(crate) fn named(application: &str) -> Properties {
    Properties::new().with(text("application.name"), text(application))
}

/// `items` as properties.
pub(crate) fn properties(items: &[(&str, &str)]) -> Properties {
    items
        .iter()
        .fold(Properties::new(), |properties, (key, value)| {
            properties.with(text(key), text(value))
        })
}

/// `text` as a protocol's string.
pub(crate) fn text(text: &str) -> Text {
    Text::new(text).expect("no zero")
}

/// The global of the client whose application is `application`, as
/// `connection` sees it, waited for: the events that bring it read.
pub(crate) fn client_named(connection: &mut Connection, application: &str) -> Global {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        if let Some(global) = connection
            .registry()
            .of(Interface::Client)
            .find(|global| global.properties.get("application.name") == Some(&text(application)))
        {
            return global.clone();
        }
        assert!(
            Instant::now() < deadline,
            "no client of {application} came in time"
        );
        connection
            .receive(Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// The global of the camera's node, as `connection` sees it.
pub(crate) fn camera(connection: &Connection) -> Global {
    connection
        .registry()
        .of(Interface::Node)
        .find(|global| global.properties.get("node.name") == Some(&text(CAMERA)))
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "the camera's node, which the daemon's configuration makes, among {:?}",
                connection.registry().iter().collect::<Vec<_>>()
            )
        })
}
