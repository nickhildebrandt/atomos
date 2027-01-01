// SPDX-License-Identifier: GPL-3.0-or-later

//! The sound server's socket listening before any app runs, and the
//! Sound Recorder's microphones found on the provider's first start: here
//! with the server started by the first connection (systemd.socket(5),
//! `Accept=no`), the latest the server may come.
//!
//! Until 2026-12-27 the person's manager listened on
//! `pipewire-pulse.socket` from `sockets.target`, which every app's unit is
//! ordered after, and started `pipewire-pulse` on the first connection,
//! handing it the listening socket; since then the session's unit starts
//! after the person's PulseAudio server, `pipewire-pulse@<uid>.service`,
//! which serves before any app (measurement 0232, amended 2026-12-27). The
//! test plays both parts of the socket's form with the programs that implement
//! them: `systemd-socket-activate`, systemd's own of the activation
//! protocol, listens on the `PulseAudio` protocol's socket, and on the
//! first connection executes a `PipeWire` daemon with its `PulseAudio`
//! module, which takes the socket it is handed (`LISTEN_FDS`). The daemon
//! has one source and no session manager, its runtime directory the kit's
//! directory of the test's own, and reaches no bus; the test itself never
//! connects to the socket, so the connection that starts the server is
//! the app's.

use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_microphones::Found;
use atomos_sound_recorder::devices::{Devices, SESSION};
use atomos_sound_recorder::window::Window;
use atomos_testkit::bus::{CLOSED, SESSION_BUS};
use atomos_testkit::timeout::Timeout;
use gstreamer::prelude::*;

use super::{TONE, fresh_settings, places, registered, said, scratch, until};

/// The source's name.
const MICROPHONE: &str = "atomos_test_microphone";

/// The source's description.
const DESCRIPTION: &str = "Test Microphone";

/// The daemon's configuration: the native protocol and what a node needs,
/// a driver that clocks the graph, the default metadata -- the source the
/// default, as `WirePlumber` would hold it -- the source, and the
/// `PulseAudio` server at `{socket}`, its D-Bus name left unclaimed.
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
                { key = default.audio.source value = { name = atomos_test_microphone } }
            ] } }
    { factory = adapter
        args = { factory.name = support.null-audio-sink node.name = "atomos_test_microphone"
            node.description = "Test Microphone" media.class = Audio/Source/Virtual
            audio.channels = 1 audio.position = [ MONO ] } }
]
pulse.properties = {
    server.address = [ "unix:{socket}" ]
    server.dbus-name = ""
}
"#;

/// What `systemd-socket-activate` says once its socket listens.
const LISTENING: &str = "Listening on ";

/// What it says as the first connection comes.
const ATTEMPT: &str = "Communication attempt on fd 3.";

/// What it says as it executes the server in its place.
const EXECUTED: &str = "Execing pipewire ";

/// The window tests of the topic.
pub(crate) fn sound_server_tests() -> Vec<Test> {
    vec![Test::new(
        "the_sound_server_its_socket_starts_lists_the_microphones_on_the_provider_s_first_start",
        socket_started,
    )]
}

/// The sound server behind its socket, listening, started by the first
/// connection.
struct SoundServer {
    /// Its runtime directory: its socket and its configuration.
    directory: atomos_testkit::shallow::Directory,
    /// `systemd-socket-activate`, and the daemon it becomes.
    child: Child,
    /// What both say on their standard error, line by line, as they say
    /// it.
    lines: mpsc::Receiver<String>,
}

impl SoundServer {
    /// The socket listening, and nothing behind it yet.
    fn listening() -> Self {
        let directory = atomos_testkit::shallow::directory("sound")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let socket = directory.path().join("native");
        let configuration = directory.path().join("pipewire.conf");
        std::fs::write(
            &configuration,
            CONFIGURATION.replace("{socket}", &socket.to_string_lossy()),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        // The server's environment is the variables named here and the
        // protocol's, as a service's is its manager's: whatever else the
        // test's process has is left behind at the execution.
        let runtime = directory.path().display();
        let mut child = atomos_testkit::run::command("systemd-socket-activate")
            .arg("--listen")
            .arg(&socket)
            .arg(format!("--setenv=XDG_RUNTIME_DIR={runtime}"))
            .arg(format!("--setenv=PIPEWIRE_RUNTIME_DIR={runtime}"))
            .arg(format!("--setenv={SESSION_BUS}={CLOSED}"))
            .arg("pipewire")
            .arg("-c")
            .arg(&configuration)
            // Said on its standard error, whatever it was started under.
            .env("SYSTEMD_LOG_TARGET", "console")
            .env_remove("JOURNAL_STREAM")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "systemd-socket-activate, of Debian's systemd, and pipewire, \
                     which ci/host-setup.sh installs: {}",
                    said(&error)
                )
            });
        let errors = child
            .stderr
            .take()
            .unwrap_or_else(|| panic!("its standard error is piped"));
        let (told, lines) = mpsc::channel();
        // Read to its end, so that neither program waits on a full pipe.
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(errors).lines() {
                let Ok(line) = line else { break };
                if told.send(line).is_err() {
                    break;
                }
            }
        });
        let server = Self {
            directory,
            child,
            lines,
        };
        let first = server.next_line();
        assert!(
            first.starts_with(LISTENING),
            "systemd-socket-activate: {first}"
        );
        server
    }

    /// The next line said, within an answer's bound.
    fn next_line(&self) -> String {
        self.lines
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("the sound server said no more: {}", said(&error)))
    }

    /// Whether a line was said that was not read yet.
    fn said_more(&self) -> bool {
        self.lines.try_recv().is_ok()
    }

    /// The `PulseAudio` protocol's socket.
    fn socket(&self) -> PathBuf {
        self.directory.path().join("native")
    }
}

impl Drop for SoundServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The session's provider, told the server at a socket until it is
/// dropped: one object a process, as `GStreamer` makes it, so the window's
/// microphones start this one, and the tests after this one find it as
/// the session has it, whether this one passed or not.
struct Told(gstreamer::DeviceProvider);

impl Told {
    /// The session's provider, told the server at `socket`.
    fn server(socket: &Path) -> Self {
        let provider = gstreamer::DeviceProviderFactory::by_name(SESSION.provider)
            .unwrap_or_else(|| panic!("{}, of gstreamer1.0-pulseaudio", SESSION.provider));
        provider.set_property("server", format!("unix:{}", socket.display()));
        Self(provider)
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        self.0.set_property("server", None::<String>);
    }
}

/// The socket listens and nothing is behind it, the server started by the
/// window's provider as it connects: the microphones are found on the
/// provider's first start, each said by the server's own words.
fn socket_started() {
    atomos_gstreamer::started().unwrap_or_else(|error| panic!("{}", said(&error)));
    let server = SoundServer::listening();
    let told = Told::server(&server.socket());
    let provider = &told.0;
    assert!(!provider.is_started(), "no other test holds it");
    let root = scratch("sound-server-");
    let devices = Devices {
        provider: SESSION.provider,
        ..TONE
    };
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        &places(root.path()),
        devices,
    );
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(!provider.is_started(), "started by the window's load alone");
    assert!(
        !server.said_more(),
        "listening, and nothing started before the window's start"
    );
    window.load();
    let microphones = window.microphones();
    until("the microphone is found", || microphones.listed());
    assert_eq!(
        microphones.found(),
        [Found {
            name: MICROPHONE.to_owned(),
            description: DESCRIPTION.to_owned(),
            channels: Some(1),
            default: true,
            monitor: false,
        }]
    );
    assert_eq!(window.unavailable(), None, "a recording can be made");
    // The server's own words: started by the first connection, the app's.
    assert_eq!(server.next_line(), ATTEMPT);
    let executed = server.next_line();
    assert!(executed.starts_with(EXECUTED), "{executed}");
    window.destroy();
    until("the provider let go", || !provider.is_started());
}
