// SPDX-License-Identifier: GPL-3.0-or-later

//! A `PipeWire` daemon of the test's own, on a runtime directory of its
//! own, with its `PulseAudio` module and two devices -- a sink and a source
//! of PipeWire's null devices -- and no session manager: the server the
//! Sound page speaks to (decision 0241), shared by the protocol's test
//! (`tests/pulse.rs`) and the window tests. Devices come and go as a
//! session's do: each made by a `pw-cli` of its own and destroyed with that
//! client as it quits.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};

use atomos_cryptography::tls::Uninterrupted;
use atomos_pulseaudio::{self as pulse, DESCRIPTOR, Direction, Packet, Request};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_system_settings::settings::SCHEMA;
use atomos_testkit::bus::{CLOSED, SESSION_BUS};
use atomos_testkit::timeout::Timeout;

/// The sink's name.
pub(crate) const SPEAKERS: &str = "atomos_test_speakers";

/// The source's name.
pub(crate) const MICROPHONE: &str = "atomos_test_microphone";

/// The daemon's configuration: the native protocol and what a node needs,
/// a driver that clocks the graph, the default metadata the server keeps
/// the defaults in -- holding the two devices as WirePlumber would hold
/// them -- the `{devices}`, and the `PulseAudio` server listening at
/// `{socket}` alone, its D-Bus name left unclaimed: the test's daemon
/// reaches no bus.
const CONFIGURATION: &str = r#"context.properties = { core.daemon = true core.name = pipewire-0 }
context.spa-libs = {
    audio.convert.* = audioconvert/libspa-audioconvert
    support.* = support/libspa-support
}
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-spa-node-factory }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-access }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-link-factory }
    { name = libpipewire-module-protocol-pulse }
]
context.objects = [
    { factory = spa-node-factory
        args = { factory.name = support.node.driver node.name = Dummy-Driver priority.driver = 200000 } }
    { factory = metadata
        args = { metadata.name = default
            metadata.values = [
                { key = default.audio.sink value = { name = atomos_test_speakers } }
                { key = default.audio.source value = { name = atomos_test_microphone } }
            ] } }
{devices}
]
pulse.properties = {
    server.address = [ "unix:{socket}" ]
    server.dbus-name = ""
}
"#;

/// The two devices, a sink and a source, as the configuration makes them.
pub(crate) const DEVICES: &str = r#"    { factory = adapter
        args = { factory.name = support.null-audio-sink node.name = "atomos_test_speakers"
            node.description = "Test Speakers" media.class = Audio/Sink audio.position = [ FL FR ] } }
    { factory = adapter
        args = { factory.name = support.null-audio-sink node.name = "atomos_test_microphone"
            node.description = "Test Microphone" media.class = Audio/Source/Virtual audio.position = [ MONO ] } }"#;

/// A daemon of the test's own, ended with it.
pub(crate) struct Daemon {
    /// Its runtime directory: its sockets, its configuration, its log.
    directory: atomos_testkit::shallow::Directory,
    /// The daemon.
    child: Child,
}

impl Daemon {
    /// A daemon started with the two devices, its `PulseAudio` socket
    /// accepting.
    pub(crate) fn started() -> Self {
        Self::started_at(
            atomos_testkit::shallow::directory("pulse")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            DEVICES,
        )
    }

    /// A daemon started with no device at all.
    pub(crate) fn without_devices() -> Self {
        Self::started_at(
            atomos_testkit::shallow::directory("pulse")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            "",
        )
    }

    /// A daemon started in `directory` with `devices`, its `PulseAudio`
    /// socket accepting: a place a page may already be told of.
    pub(crate) fn started_at(directory: atomos_testkit::shallow::Directory, devices: &str) -> Self {
        let socket = directory.path().join("native");
        let configuration = directory.path().join("pipewire.conf");
        std::fs::write(
            &configuration,
            CONFIGURATION
                .replace("{socket}", &socket.to_string_lossy())
                .replace("{devices}", devices),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let child = spawned(directory.path(), &configuration);
        let daemon = Self { directory, child };
        daemon.accepting();
        daemon
    }

    /// The daemon stopped, its socket gone and its directory kept: a server
    /// that went away.
    pub(crate) fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(self.socket());
    }

    /// The daemon started again in its directory, as it was configured.
    pub(crate) fn resume(&mut self) {
        self.child = spawned(
            self.directory.path(),
            &self.directory.path().join("pipewire.conf"),
        );
        self.accepting();
    }

    /// The daemon halted where it is, as `SIGSTOP` halts it: its socket
    /// still there and taking what is sent, nothing answered -- a server
    /// that hangs.
    pub(crate) fn halt(&self) {
        self.signalled(Signal::STOP);
    }

    /// The halted daemon let run again (`SIGCONT`).
    pub(crate) fn go_on(&self) {
        self.signalled(Signal::CONT);
    }

    /// `signal` sent to the daemon.
    fn signalled(&self, signal: Signal) {
        let pid = Pid::from_child(self.child.id()).unwrap_or_else(|| panic!("no daemon's ID"));
        kill_process(pid, signal)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&std::io::Error::from(error))));
    }

    /// Waits until the `PulseAudio` server says it listens on its socket,
    /// within the bound of an answer: its word in the daemon's log, looked
    /// for again each time the kernel says the log was written to. The
    /// server says it once `listen(2)` returned (PipeWire 1.4.2,
    /// module-protocol-pulse's `start_unix_server`: bind, listen, then
    /// "listening on unix:<path>", an informational message), after which a
    /// client is never refused -- never as its socket's file is made, at
    /// `bind(2)`, before it listens.
    fn accepting(&self) {
        let listening = format!("listening on unix:{}", self.socket().display());
        assert!(
            atomos_testkit::watched::until(
                self.directory.path(),
                Timeout::Answer.duration(),
                || self.log().lines().any(|line| line.ends_with(&listening)),
            ),
            "the PulseAudio server did not say it listens in time: {}",
            self.log()
        );
    }

    /// The `PulseAudio` server's socket.
    pub(crate) fn socket(&self) -> PathBuf {
        self.directory.path().join("native")
    }

    /// The values of the server's reply to `request`, asked on a
    /// connection of its own, authenticated and named as a client of the
    /// test's: what the server holds, as another client sees it.
    pub(crate) fn asked(&self, request: &Request) -> Vec<u8> {
        let mut stream = Uninterrupted::new(
            UnixStream::connect(self.socket())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            Timeout::Answer.duration(),
        );
        let mut properties = std::collections::BTreeMap::new();
        properties.insert(String::from("application.name"), String::from("Test"));
        let requests = [
            Request::Authenticate,
            Request::Name(properties),
            request.clone(),
        ];
        let mut values = Vec::new();
        for (tag, sent) in (0..).zip(&requests) {
            stream
                .write_all(&pulse::packet(sent, tag))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            values = loop {
                let mut descriptor = [0; DESCRIPTOR];
                stream
                    .read_exact(&mut descriptor)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let mut payload =
                    vec![
                        0;
                        pulse::length(&descriptor)
                            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                    ];
                stream
                    .read_exact(&mut payload)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                match pulse::read(&payload) {
                    Ok(Packet::Reply {
                        tag: replied,
                        values,
                    }) if replied == tag => break values,
                    Ok(Packet::Failed { tag: replied, code }) if replied == tag => {
                        panic!("{sent:?} refused: {code}")
                    }
                    _ => {}
                }
            };
        }
        values
    }

    /// The streams of `direction` the server lists, as another client
    /// asks: what plays (an output's), or what records.
    pub(crate) fn streams(&self, direction: Direction) -> Vec<pulse::streams::Stream> {
        let (request, recorded) = match direction {
            Direction::Output => (Request::Playbacks, false),
            Direction::Input => (Request::Recordings, true),
        };
        pulse::streams::streams(&self.asked(&request), recorded)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// What the daemon said.
    fn log(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("daemon.log")).unwrap_or_default()
    }
}

/// `pipewire` started with `configuration`, its runtime directory and its
/// log in `directory`, nothing of the session's own sound reached.
fn spawned(directory: &Path, configuration: &Path) -> Child {
    let log = std::fs::File::create(directory.join("daemon.log"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let errors = log
        .try_clone()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit::run::command("pipewire")
        .arg("-c")
        .arg(configuration)
        .env("XDG_RUNTIME_DIR", directory)
        .env("PIPEWIRE_RUNTIME_DIR", directory)
        .env_remove("PIPEWIRE_REMOTE")
        .env_remove("PULSE_SERVER")
        .env(SESSION_BUS, CLOSED)
        // Its informational messages, the word that it listens among them.
        .env("PIPEWIRE_DEBUG", "3")
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(errors)
        .spawn()
        .unwrap_or_else(|error| {
            panic!(
                "pipewire, which ci/host-setup.sh installs: {}",
                atomos_error::said(&error)
            )
        })
}

/// A device a client of the daemon's holds, as a session's device is
/// there while its card is: made as `pw-cli` reads its command, and gone
/// as `pw-cli` quits.
pub(crate) struct Device {
    /// The `pw-cli` holding it.
    child: Child,
}

impl Daemon {
    /// A sink named `name`, described as `description`, held until the
    /// returned device is dropped; listed once the server lists it.
    pub(crate) fn sink(&self, name: &str, description: &str) -> Device {
        self.node(&format!(
            "factory.name = support.null-audio-sink node.name = \"{name}\" \
             node.description = \"{description}\" media.class = Audio/Sink audio.position = [ FL FR ]"
        ))
    }

    /// An application's stream playing, named `name` -- a node of the
    /// class the server lists as a sink input, as a player's stream is --
    /// held until the returned device is dropped. It gives itself the
    /// Settings' own `application.id`, as any program may: the breaker of
    /// a page that passed over a stream by the name it gives itself.
    pub(crate) fn player(&self, name: &str) -> Device {
        self.node(&format!(
            "factory.name = support.null-audio-sink node.name = \"atomos_test_player\" \
             media.name = \"{name}\" application.name = \"{name}\" \
             application.id = \"{SCHEMA}\" \
             media.class = Stream/Output/Audio audio.position = [ FL FR ]"
        ))
    }

    /// A node of the adapter of `properties`, held by a `pw-cli` of its own
    /// until the returned device is dropped.
    fn node(&self, properties: &str) -> Device {
        let mut child = atomos_testkit::run::command("pw-cli")
            .arg("-r")
            .arg("pipewire-0")
            .env("PIPEWIRE_RUNTIME_DIR", self.directory.path())
            .env(SESSION_BUS, CLOSED)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "pw-cli, of pipewire-bin, which ci/host-setup.sh installs: {}",
                    atomos_error::said(&error)
                )
            });
        let command = format!("create-node adapter {{ {properties} }}\n");
        if let Some(input) = child.stdin.as_mut() {
            std::io::Write::write_all(input, command.as_bytes())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        Device { child }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // `pw-cli` ends at its `quit` command, and its node with it; the end
        // of its input alone does not end it (PipeWire 1.4.2: still running
        // after 40 s, where `quit` ends it within 15 ms).
        if let Some(mut input) = self.child.stdin.take() {
            let _ = std::io::Write::write_all(&mut input, b"quit\n");
        }
        // Its end is told by its pidfd; past an answer's bound, it is
        // killed below.
        let _ =
            atomos_testkit::processes::ended_within(self.child.id(), Timeout::Answer.duration());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
