// SPDX-License-Identifier: Apache-2.0

//! PipeWire's own daemon, the one the image ships (Debian's `pipewire`,
//! which `ci/host-setup.sh` installs), on a runtime directory of the
//! test's own, with no session manager and no session daemon behind it
//! (the gate machines mask the user's `pipewire.socket`; a test never
//! leans on one). The one daemon of atomos-pipewire's tests and the
//! compositor's.
//!
//! Its client nodes are made by its `client-node` factory and its adapter,
//! and linked by its `link-factory` (`pw-link`, [`Daemon::link`]), as a
//! session manager would link them.
//!
//! It listens on two sockets, as the access agent's daemon will: its
//! clients' [`CLIENTS`], and the manager's [`MANAGER`], whose clients
//! `libpipewire-module-access` leaves unrestricted. A client of
//! [`CLIENTS`] is let in as [`Clients`] says: unrestricted, as a person's
//! daemon lets in a program of no sandbox -- the compositor's casts -- or
//! without permissions -- suspended, its messages unread -- until a
//! manager grants them. Its graph holds two nodes: the driver that clocks
//! it, and a second driver standing in for a camera (`Video/Source`,
//! [`CAMERA`]), so that there is a node to grant and to take back.
//!
//! The runtime directory is a shallow one ([`crate::shallow`]), never under
//! `CARGO_TARGET_TMPDIR`: the daemon binds its sockets by their paths,
//! which at the coverage stage's depth are longer than an address holds.
//! A client reaches them through the directory's descriptor.

use std::fs::File;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::Path;
use std::process::{Child, Stdio};

use atomos_error::said;
use atomos_pipewire::connection::Connection;
use atomos_pipewire::pod::Text;
use atomos_pipewire::properties::Properties;

use crate::own_time::Within;
use crate::timeout::Timeout;

/// The clients' socket.
pub const CLIENTS: &str = "pipewire-0";

/// The socket whose clients are unrestricted: the manager's.
pub const MANAGER: &str = "pipewire-0-manager";

/// The name of the node that stands in for a camera.
pub const CAMERA: &str = "atomos-test-camera";

/// The file in the runtime directory the daemon writes what it says to.
pub const LOG: &str = "daemon.log";

/// How a client of [`CLIENTS`] is let in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clients {
    /// Unrestricted, as a person's daemon lets in a program of no sandbox.
    Unrestricted,
    /// Without permissions until a manager grants them
    /// (`libpipewire-module-access`'s `default`, with no session manager).
    Granted,
}

impl Clients {
    /// The access `libpipewire-module-access` gives the socket's clients.
    const fn access(self) -> &'static str {
        match self {
            Self::Unrestricted => "unrestricted",
            Self::Granted => "default",
        }
    }
}

/// The daemon's configuration, its clients let in as `clients` says: the
/// native protocol on both sockets, client nodes and the adapter around
/// them, links made on request, the access module judging by socket, and
/// the two driver nodes.
fn configuration(clients: Clients) -> String {
    format!(
        r#"context.properties = {{ core.daemon = true core.name = pipewire-0 }}
context.spa-libs = {{
    support.* = support/libspa-support
    video.convert.* = videoconvert/libspa-videoconvert
}}
context.modules = [
    {{ name = libpipewire-module-protocol-native
        args = {{ sockets = [ {{ name = "{CLIENTS}" }} {{ name = "{MANAGER}" }} ] }} }}
    {{ name = libpipewire-module-spa-node-factory }}
    {{ name = libpipewire-module-client-node }}
    {{ name = libpipewire-module-adapter }}
    {{ name = libpipewire-module-link-factory }}
    {{ name = libpipewire-module-access
        args = {{ access.socket = {{ {CLIENTS} = "{access}" {MANAGER} = "unrestricted" }} }} }}
]
context.objects = [
    {{ factory = spa-node-factory
        args = {{ factory.name = support.node.driver node.name = Dummy-Driver priority.driver = 200000 }} }}
    {{ factory = spa-node-factory
        args = {{ factory.name = support.node.driver node.name = {CAMERA} media.class = Video/Source }} }}
]
"#,
        access = clients.access()
    )
}

/// The daemon; it ends with this.
#[derive(Debug)]
pub struct Daemon {
    /// Its runtime directory: its sockets, its configuration, its log.
    directory: crate::shallow::Directory,
    /// The directory, held open, which its sockets are reached through.
    opened: File,
    /// The daemon.
    child: Child,
}

impl Daemon {
    /// A daemon started on a runtime directory of its own, its clients let
    /// in as `clients` says, both its sockets accepting.
    ///
    /// # Panics
    ///
    /// Where the directory cannot be made, `pipewire` cannot be started,
    /// or its sockets do not accept within an answer's timeout: saying
    /// what the daemon said.
    #[must_use]
    pub fn started(clients: Clients) -> Self {
        Self::started_with(&configuration(clients))
    }

    /// A daemon of the configuration `configuration` -- a session policy's
    /// tests give it the factories a policy makes its objects through --,
    /// started as [`Daemon::started`] starts one; the configuration
    /// listens on [`CLIENTS`] and [`MANAGER`].
    ///
    /// # Panics
    ///
    /// As [`Daemon::started`].
    #[must_use]
    pub fn started_with(configuration: &str) -> Self {
        // A shallow directory (CONTRIBUTING.md §5d rule 31): the daemon
        // binds its sockets by their paths.
        let directory = crate::shallow::directory("pipewire").expect("a directory of its own");
        let file = directory.path().join("pipewire.conf");
        std::fs::write(&file, configuration).expect("its configuration");
        let log = File::create(directory.path().join(LOG)).expect("its log");
        let errors = log.try_clone().expect("its log, again");
        let child = crate::run::orphanless("pipewire")
            .arg("-c")
            .arg(&file)
            .env("XDG_RUNTIME_DIR", directory.path())
            .env("PIPEWIRE_RUNTIME_DIR", directory.path())
            .env("PIPEWIRE_DEBUG", "3")
            .env_remove("PIPEWIRE_REMOTE")
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(errors)
            .spawn()
            .expect("pipewire, which ci/host-setup.sh installs");
        let opened = File::open(directory.path()).expect("its directory, opened");
        let daemon = Self {
            directory,
            opened,
            child,
        };
        // The kernel says nothing when a socket starts to listen: whether
        // both accept is asked again until they do, or the daemon ends.
        let sockets = [CLIENTS, MANAGER].map(|name| daemon.runtime().join(name));
        let within = Within::new(Timeout::Answer.duration());
        let waited = crate::accepting::waited(&sockets, daemon.child.id(), &within);
        waited.unwrap_or_else(|unready| panic!("{}; it said: {}", said(&unready), daemon.log()));
        daemon
    }

    /// Its runtime directory, where its sockets are, for a program a test
    /// runs.
    #[must_use]
    pub fn runtime(&self) -> &Path {
        self.directory.path()
    }

    /// Its runtime directory, held open: what a connection's socket is
    /// reached through.
    #[must_use]
    pub fn directory(&self) -> BorrowedFd<'_> {
        self.opened.as_fd()
    }

    /// A client connected to the socket `socket`, its application named
    /// `application`.
    ///
    /// # Panics
    ///
    /// Where the daemon does not let it connect: saying what the daemon
    /// said.
    #[must_use]
    pub fn client(&self, socket: &str, application: &str) -> Connection {
        let answer = Timeout::Answer.duration();
        let opened = Connection::open(self.opened.as_fd(), socket, &named(application), answer);
        opened.unwrap_or_else(|error| panic!("{}; it said: {}", said(&error), self.log()))
    }

    /// What the daemon wrote.
    #[must_use]
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.runtime().join(LOG)).unwrap_or_default()
    }

    /// The daemon ended, killed as a daemon that fails ends: its sockets
    /// stay where they were bound, and nothing answers on them.
    pub fn stop(&mut self) {
        let _killed = self.child.kill();
        let _reaped = self.child.wait();
    }

    /// `pw-link` of the daemon, with `arguments`, started: it waits for
    /// the link it makes, so the test drives the nodes while it runs.
    ///
    /// # Panics
    ///
    /// Where `pw-link` cannot be started.
    #[must_use]
    pub fn link(&self, arguments: &[&str]) -> Child {
        self.pw_link()
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("pw-link, which ci/host-setup.sh installs")
    }

    /// `pw-link` of the daemon watching its ports of `which`, `-o` the
    /// outputs and `-i` the inputs (`-m`): it writes each it lists, then
    /// each added as it comes, with its id (`-I`), until it is killed.
    ///
    /// # Panics
    ///
    /// Where `pw-link` cannot be started.
    #[must_use]
    pub fn watch_ports(&self, which: &str) -> Child {
        self.pw_link()
            .args([which, "-I", "-m"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("pw-link, which ci/host-setup.sh installs")
    }

    /// `pw-link`, a client of the daemon's clients' socket.
    fn pw_link(&self) -> std::process::Command {
        let mut command = crate::run::orphanless("pw-link");
        command
            .env("XDG_RUNTIME_DIR", self.runtime())
            .env("PIPEWIRE_RUNTIME_DIR", self.runtime())
            .env_remove("PIPEWIRE_REMOTE");
        command
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The id of the first port of the node `node` that `watched` -- what
/// [`Daemon::watch_ports`] wrote -- says is there: listed (`= `) or added
/// (`+ `), as `<id> <node>:<port>`.
#[must_use]
pub fn port_of(watched: &str, node: &str) -> Option<String> {
    watched
        .lines()
        .filter_map(|line| line.strip_prefix("= ").or_else(|| line.strip_prefix("+ ")))
        .find_map(|line| {
            let mut words = line.split_whitespace();
            let id = words.next()?;
            words
                .next()?
                .strip_prefix(node)?
                .starts_with(':')
                .then(|| id.to_owned())
        })
}

/// A client's properties naming its application `application`.
///
/// # Panics
///
/// Where `application` holds a zero, which no protocol's string carries.
#[must_use]
pub fn named(application: &str) -> Properties {
    Properties::new().with(text("application.name"), text(application))
}

/// `items` as properties.
///
/// # Panics
///
/// Where a key or a value holds a zero, which no protocol's string carries.
#[must_use]
pub fn properties(items: &[(&str, &str)]) -> Properties {
    items
        .iter()
        .fold(Properties::new(), |properties, (key, value)| {
            properties.with(text(key), text(value))
        })
}

/// `text` as a protocol's string.
///
/// # Panics
///
/// Where `text` holds a zero, which no protocol's string carries.
#[must_use]
pub fn text(text: &str) -> Text {
    Text::new(text).expect("no zero")
}

#[cfg(test)]
mod tests {
    use super::{CLIENTS, Clients, Daemon, LOG, MANAGER, configuration, port_of};
    use crate::accepting::accepts;

    /// Verifies: STD-TEST-12. Technique: state-transition -- started, a
    /// client connected, stopped. Oracle: `listen(2)`'s contract and the
    /// daemon's own file: started, both sockets accept and a client of the
    /// clients' socket is let in; its log is what it wrote to its file, so
    /// far;
    /// stopped, its sockets stay and neither accepts.
    #[test]
    fn a_daemon_accepts_on_both_sockets_until_it_is_stopped_and_its_log_is_its_file() {
        let mut daemon = Daemon::started(Clients::Unrestricted);
        let sockets = [CLIENTS, MANAGER].map(|name| daemon.runtime().join(name));
        assert!(sockets.iter().all(|socket| accepts(socket)));
        let _client = daemon.client(CLIENTS, "atomos-testkit");
        let written = std::fs::read_to_string(daemon.runtime().join(LOG)).expect("its log");
        // What it wrote so far, and whatever it writes meanwhile after it.
        assert!(daemon.log().starts_with(&written));
        daemon.stop();
        assert!(
            sockets
                .iter()
                .all(|socket| socket.exists() && !accepts(socket))
        );
        assert!(daemon.log().starts_with(&written));
    }

    /// Verifies: STD-TEST-12. Technique: partition -- a line listed, one
    /// added, one of another node whose name begins as the node's, one of
    /// neither kind, and none at all. Oracle: `pw-link -I -m`'s lines, as
    /// PipeWire 1.4.2 writes them.
    #[test]
    fn a_node_s_port_is_found_listed_or_added_and_no_other_s() {
        let watched = "  12 other:out\n= 30 atomos-cast-00:output_0\n+ 41 atomos-cast-0:output_0\n";
        assert_eq!(port_of(watched, "atomos-cast-0"), Some("41".to_owned()));
        assert_eq!(
            port_of("= 7 viewer:input_0", "viewer"),
            Some("7".to_owned())
        );
        assert_eq!(port_of(watched, "viewer"), None);
        assert_eq!(port_of("", "viewer"), None);
    }

    /// Verifies: STD-TEST-12. Technique: partition -- each way a client of
    /// the clients' socket is let in. Oracle: `libpipewire-module-access`'s
    /// `access.socket` values -- `unrestricted`, and `default`, which
    /// leaves the permissions to a manager.
    #[test]
    fn the_clients_socket_lets_clients_in_as_asked_and_the_manager_s_unrestricted() {
        let unrestricted = configuration(Clients::Unrestricted);
        assert!(
            unrestricted.contains(
                r#"access.socket = { pipewire-0 = "unrestricted" pipewire-0-manager = "unrestricted" }"#
            ),
            "{unrestricted}"
        );
        let granted = configuration(Clients::Granted);
        assert!(
            granted.contains(
                r#"access.socket = { pipewire-0 = "default" pipewire-0-manager = "unrestricted" }"#
            ),
            "{granted}"
        );
    }
}
