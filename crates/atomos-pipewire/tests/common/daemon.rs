// SPDX-License-Identifier: Apache-2.0

//! PipeWire's own daemon, the testkit's ([`atomos_testkit::pipewire`]):
//! its two sockets handed to it, so that a client connects the moment it
//! is started, and its clients made here, by atomos-pipewire's own
//! connection. Of its configuration, the factories a session policy makes
//! its objects through, and, for the tests of a manager's grants
//! ([`Daemon::with_camera`]), a second driver standing in for a camera
//! (`Video/Source`), so that there is a node to grant and to take back.
//!
//! The client reaches the daemon's sockets through its runtime directory's
//! descriptor, however deep the directory lies.

use std::fs::File;
use std::ops::Deref;
use std::os::fd::AsFd as _;
use std::time::Instant;

use atomos_pipewire::connection::Connection;
use atomos_pipewire::pod::Text;
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::Interface;
use atomos_pipewire::registry::Global;
use atomos_testkit::timeout::Timeout;

/// The programs' socket, whose clients wait for a manager's grant.
pub(crate) const CLIENTS: &str = atomos_testkit::pipewire::CLIENTS;

/// The manager's socket, whose clients are unrestricted.
pub(crate) const MANAGER: &str = atomos_testkit::pipewire::MANAGER;

/// The name of the node that stands in for a camera.
pub(crate) const CAMERA: &str = "atomos-test-camera";

/// The camera's node, an item of the configuration's `context.objects`.
const CAMERA_NODE: &str = r"    { factory = spa-node-factory
        args = { factory.name = support.node.driver node.name = atomos-test-camera media.class = Video/Source } }
";

/// The testkit's daemon, with its clients made by atomos-pipewire; it ends
/// with this.
pub(crate) struct Daemon(atomos_testkit::pipewire::Daemon);

impl Daemon {
    /// A daemon of the testkit's configuration, both its sockets accepting.
    pub(crate) fn started() -> Self {
        Self(atomos_testkit::pipewire::Daemon::started())
    }

    /// [`Daemon::started`], with the node that stands in for a camera
    /// ([`CAMERA`]).
    pub(crate) fn with_camera() -> Self {
        let configuration = atomos_testkit::pipewire::configuration(CAMERA_NODE);
        Self(atomos_testkit::pipewire::Daemon::started_with(
            &configuration,
        ))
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
}

impl Deref for Daemon {
    type Target = atomos_testkit::pipewire::Daemon;

    fn deref(&self) -> &Self::Target {
        &self.0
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
            CLIENTS,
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
