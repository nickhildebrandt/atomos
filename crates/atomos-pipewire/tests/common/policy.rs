// SPDX-License-Identifier: Apache-2.0

//! What a session policy's tests run against: PipeWire's own daemon
//! (`atomos_testkit_oracles::pipewire::daemon::Daemon`) of the configuration
//! [`POLICY`], or the person's own daemon of the session a QEMU test runs
//! them in ([`Session`]) -- each a daemon whose words a failed step says
//! ([`Logged`]).

use std::fs::File;
use std::os::fd::AsFd;

use atomos_pipewire::connection::Connection;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_oracles::pipewire::daemon::{CLIENTS, Daemon, named};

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
